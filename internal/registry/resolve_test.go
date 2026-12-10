package registry_test

import (
	"context"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/api"
	"github.com/tgrecojr/whalewatch/internal/image"
	"github.com/tgrecojr/whalewatch/internal/registry"
)

var _ api.Resolver = (*registry.Client)(nil)

func manifestRequests(r *rig) int {
	return r.reg.count(func(s seen) bool { return strings.Contains(s.Path, "/manifests/") })
}

func available(t *testing.T, err error) []string {
	t.Helper()
	var pe *image.PlatformError
	if !asPlatform(err, &pe) {
		t.Fatalf("error %v is not a PlatformError", err)
	}
	return pe.Available
}

// @spec REG-RES-002
func TestAReferenceWithADigestIsFetchedByDigestAndNotByTag(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "", imgOpts{})
	got, err := r.client.Resolve(context.Background(), image.Reference{Registry: r.host, Repository: "team/app", Tag: "moved", Digest: b.digest}, "")
	if err != nil || got.Digest != b.digest {
		t.Fatalf("resolved %+v, %v, want %s", got, err, b.digest)
	}
	if n := r.reg.count(func(s seen) bool { return strings.HasSuffix(s.Path, "/manifests/moved") }); n != 0 {
		t.Errorf("the tag was fetched %d times, want the digest to decide", n)
	}
}

// @spec REG-RES-003
func TestAManifestWhoseContentIsNotItsDigestIsNotTrusted(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "", imgOpts{})
	other := r.reg.image("team/other", "", imgOpts{layers: []layer{gzLayer("x")}})
	r.reg.putManifest("team/app", b.digest, ociManifest, other.manifest) // stored under the digest of another
	r.reg.mu.Lock()
	r.reg.manifests["team/app|"+b.digest] = stored{ociManifest, other.manifest}
	r.reg.mu.Unlock()
	_, err := r.client.Resolve(context.Background(), image.Reference{Registry: r.host, Repository: "team/app", Digest: b.digest}, "")
	if got := answer(err); got != "unavailable" {
		t.Errorf("answered %s, want unavailable", got)
	}
}

func multi(r *rig) (amd, arm *built, indexDigest string) {
	amd = r.reg.image("team/app", "", imgOpts{platform: "linux/amd64"})
	arm = r.reg.image("team/app", "", imgOpts{platform: "linux/arm64/v8", layers: []layer{gzLayer("arm")}})
	att := idxEntry{digest: sum([]byte("att")), mediaType: ociManifest, size: 3, platform: "unknown/unknown",
		annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest"}}
	indexDigest = r.reg.index("team/app", "multi", ociIndex, entry(amd, "linux/amd64"), entry(arm, "linux/arm64/v8"), att)
	return
}

// @spec REG-RES-004, REG-RES-006
func TestAnIndexListsItsImagePlatformsOnly(t *testing.T) {
	r := newRig(t)
	multi(r)
	_, err := r.resolve("team/app", "multi", "")
	if got := answer(err); got != "platform required" {
		t.Fatalf("answered %s, want platform required", got)
	}
	if got := available(t, err); !slices.Equal(got, []string{"linux/amd64", "linux/arm64"}) {
		t.Errorf("available platforms %v, want amd64 and arm64 without the attestation", got)
	}
}

// @spec REG-RES-005, REG-RES-013
func TestAnIndexResolvesToTheMatchingImageManifest(t *testing.T) {
	r := newRig(t)
	amd, arm, idx := multi(r)
	got, err := r.resolve("team/app", "multi", "linux/arm64")
	if err != nil || got.Digest != arm.digest || got.Platform != "linux/arm64" {
		t.Fatalf("resolved %+v, %v, want %s for linux/arm64", got, err, arm.digest)
	}
	if got.Digest == idx || got.Digest == amd.digest {
		t.Error("returned the digest of the index or of another platform")
	}
}

// @spec REG-RES-006
func TestAnIndexOfOneImageNeedsNoPlatformAndOneOfNoneIsUnsupported(t *testing.T) {
	r := newRig(t)
	amd := r.reg.image("team/app", "", imgOpts{})
	att := idxEntry{digest: sum([]byte("att")), mediaType: ociManifest, size: 3, platform: "unknown/unknown"}
	r.reg.index("team/app", "one", ociIndex, entry(amd, "linux/amd64"), att)
	if got, err := r.resolve("team/app", "one", ""); err != nil || got.Digest != amd.digest {
		t.Errorf("resolved %+v, %v, want the only image", got, err)
	}
	r.reg.index("team/app", "none", ociIndex, att)
	if got := answer(errOf(r.resolve("team/app", "none", ""))); got != "unsupported" {
		t.Errorf("an index with no image answered %s, want unsupported", got)
	}
}

// @spec REG-RES-007
func TestAPlatformThatTheIndexLacksIsNotAvailable(t *testing.T) {
	r := newRig(t)
	multi(r)
	_, err := r.resolve("team/app", "multi", "linux/s390x")
	if got := answer(err); got != "platform unavailable" {
		t.Fatalf("answered %s, want platform unavailable", got)
	}
	if got := available(t, err); len(got) != 2 {
		t.Errorf("available %v, want the two platforms", got)
	}
}

// @spec REG-RES-008
func TestTheFirstOfTwoEntriesForOnePlatformIsTaken(t *testing.T) {
	r := newRig(t)
	first := r.reg.image("team/app", "", imgOpts{layers: []layer{gzLayer("one")}})
	second := r.reg.image("team/app", "", imgOpts{layers: []layer{gzLayer("two")}})
	r.reg.index("team/app", "dup", ociIndex, entry(first, "linux/amd64"), entry(second, "linux/amd64"))
	if got, err := r.resolve("team/app", "dup", "linux/amd64"); err != nil || got.Digest != first.digest {
		t.Errorf("resolved %+v, %v, want the first entry %s", got, err, first.digest)
	}
}

// @spec REG-RES-009
func TestAnIndexIsFollowedOneLevelOnly(t *testing.T) {
	r := newRig(t)
	amd := r.reg.image("team/app", "", imgOpts{})
	inner := r.reg.index("team/app", "inner", ociIndex, entry(amd, "linux/amd64"))
	r.reg.index("team/app", "outer", ociIndex, idxEntry{digest: inner, mediaType: ociIndex, platform: "linux/amd64", size: 100})
	if got := answer(errOf(r.resolve("team/app", "outer", "linux/amd64"))); got != "unsupported" {
		t.Errorf("answered %s, want unsupported", got)
	}
}

// @spec REG-RES-010
func TestDefaultVariantsAreTheSameAsNoVariantAndOthersMustMatch(t *testing.T) {
	r := newRig(t)
	arm := r.reg.image("team/app", "arm", imgOpts{platform: "linux/arm64/v8"})
	for _, ask := range []string{"linux/arm64", "linux/arm64/v8"} {
		got, err := r.resolve("team/app", "arm", ask)
		if err != nil || got.Digest != arm.digest || got.Platform != "linux/arm64" {
			t.Errorf("asking %s resolved %+v, %v, want linux/arm64", ask, got, err)
		}
	}
	amd := r.reg.image("team/app", "amd", imgOpts{platform: "linux/amd64"})
	if got, err := r.resolve("team/app", "amd", "linux/amd64/v1"); err != nil || got.Digest != amd.digest {
		t.Errorf("amd64/v1 resolved %+v, %v", got, err)
	}
	r.reg.image("team/app", "v6", imgOpts{platform: "linux/arm/v6"})
	if got := answer(errOf(r.resolve("team/app", "v6", "linux/arm/v7"))); got != "platform unavailable" {
		t.Errorf("arm/v7 for an arm/v6 image answered %s, want platform unavailable", got)
	}
	if got := answer(errOf(r.resolve("team/app", "v6", "linux/arm"))); got != "platform unavailable" {
		t.Errorf("arm for an arm/v6 image answered %s, want platform unavailable", got)
	}
	if got, err := r.resolve("team/app", "v6", "linux/arm/v6"); err != nil || got.Platform != "linux/arm/v6" {
		t.Errorf("arm/v6 resolved %+v, %v", got, err)
	}
}

// @spec REG-RES-011
func TestAnImageWithAnOperatingSystemVersionIsUnsupported(t *testing.T) {
	r := newRig(t)
	r.reg.image("team/win", "1", imgOpts{platform: "windows/amd64", configExtra: map[string]any{"os.version": "10.0.17763.1"}})
	if got := answer(errOf(r.resolve("team/win", "1", ""))); got != "unsupported" {
		t.Errorf("answered %s, want unsupported", got)
	}
}

// @spec REG-RES-012
func TestASingleImagesPlatformComesFromItsConfiguration(t *testing.T) {
	r := newRig(t)
	r.reg.image("team/app", "1", imgOpts{platform: "linux/arm64"})
	if got, err := r.resolve("team/app", "1", ""); err != nil || got.Platform != "linux/arm64" {
		t.Errorf("resolved %+v, %v, want linux/arm64", got, err)
	}
	_, err := r.resolve("team/app", "1", "linux/amd64")
	if got := answer(err); got != "platform unavailable" {
		t.Fatalf("answered %s, want platform unavailable", got)
	}
	if got := available(t, err); !slices.Equal(got, []string{"linux/arm64"}) {
		t.Errorf("available %v, want the image's own platform", got)
	}
}

// @spec REG-RES-014
func TestResolvingFetchesNoLayer(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Fatal(err)
	}
	for _, d := range b.layerDigests {
		if n := r.reg.blobRequests(d); n != 0 {
			t.Errorf("layer %s was requested %d times", d, n)
		}
	}
}

// @spec REG-RES-015
func TestAManifestsTypeIsReadFromItsContent(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	r.reg.putManifest("team/app", "1", "text/plain", b.manifest) // an unhelpful Content-Type
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Errorf("content stating its type with another Content-Type: %v", err)
	}
	bare := r.reg.image("team/app", "bare", imgOpts{mutate: func(m map[string]any) { delete(m, "mediaType") }})
	r.reg.putManifest("team/app", "bare", dockerManifest, bare.manifest)
	if got, err := r.resolve("team/app", "bare", ""); err != nil || got.Digest != bare.digest {
		t.Errorf("content stating no type, Content-Type used: %+v, %v", got, err)
	}
	r.reg.putManifest("team/app", "clash", dockerManifest, b.manifest) // the content says OCI
	if got := answer(errOf(r.resolve("team/app", "clash", ""))); got != "unsupported" {
		t.Errorf("a disagreement answered %s, want unsupported", got)
	}
}

// @spec REG-RES-016
func TestWhatIsNotAScannableContainerImageIsUnsupported(t *testing.T) {
	r := newRig(t)
	cases := map[string]imgOpts{
		"docker schema 1": {mutate: func(m map[string]any) {
			m["schemaVersion"] = 1
			m["mediaType"] = "application/vnd.docker.distribution.manifest.v1+prettyjws"
		}},
		"a helm chart": {configType: "application/vnd.cncf.helm.config.v1+json"},
		"an artifact with the empty configuration": {configType: "application/vnd.oci.empty.v1+json"},
	}
	for name, o := range cases {
		r.reg.image("team/app", name, o)
		if got := answer(errOf(r.resolve("team/app", name, ""))); got != "unsupported" {
			t.Errorf("%s answered %s, want unsupported", name, got)
		}
	}
}

// @spec REG-RES-017
func TestOversizedOrInlineContentIsUnsupported(t *testing.T) {
	r := newRig(t)
	huge := strings.Repeat("x", 5<<20)
	r.reg.image("team/app", "bigmanifest", imgOpts{mutate: func(m map[string]any) { m["annotations"] = map[string]string{"k": huge} }})
	r.reg.image("team/app", "bigconfig", imgOpts{configExtra: map[string]any{"history": huge[:2<<20]}})
	r.reg.image("team/app", "inline", imgOpts{mutate: func(m map[string]any) {
		m["layers"].([]any)[0].(map[string]any)["data"] = "YQ=="
	}})
	for _, tag := range []string{"bigmanifest", "bigconfig", "inline"} {
		if got := answer(errOf(r.resolve("team/app", tag, ""))); got != "unsupported" {
			t.Errorf("%s answered %s, want unsupported", tag, got)
		}
	}
}

// @spec REG-RES-018
func TestLayerTypesThatCannotBeScannedAreUnsupported(t *testing.T) {
	r := newRig(t)
	good := map[string]layer{
		"oci tar":    {tarFile("a", "x"), ociLayerTar},
		"oci gzip":   {gz(tarFile("a", "x")), ociLayerGzip},
		"oci zstd":   {zst(tarFile("a", "x")), ociLayerZstd},
		"docker gz":  {gz(tarFile("a", "x")), dockerLayerGz},
		"docker tar": {tarFile("a", "x"), "application/vnd.docker.image.rootfs.diff.tar"},
	}
	for name, l := range good {
		r.reg.image("team/app", name, imgOpts{layers: []layer{l}})
		if _, err := r.resolve("team/app", name, ""); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]string{
		"foreign":           "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
		"non-distributable": "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
		"encrypted":         "application/vnd.oci.image.layer.v1.tar+gzip+encrypted",
		"unknown":           "application/x-something",
	}
	for name, mt := range bad {
		r.reg.image("team/app", name, imgOpts{layers: []layer{{gz(tarFile("a", "x")), mt}}})
		if got := answer(errOf(r.resolve("team/app", name, ""))); got != "unsupported" {
			t.Errorf("%s answered %s, want unsupported", name, got)
		}
	}
}

// @spec REG-RES-019
func TestSizesThatAreNotWholeNumbersInRangeAreUnsupported(t *testing.T) {
	r := newRig(t)
	set := func(v any, all bool) func(map[string]any) {
		return func(m map[string]any) {
			for _, l := range m["layers"].([]any) {
				l.(map[string]any)["size"] = v
				if !all {
					return
				}
			}
		}
	}
	r.reg.image("team/app", "negative", imgOpts{mutate: set(-1, false)})
	r.reg.image("team/app", "overflow", imgOpts{mutate: set(int64(math.MaxInt64), true)})
	r.reg.image("team/app", "missing", imgOpts{mutate: func(m map[string]any) { delete(m["layers"].([]any)[0].(map[string]any), "size") }})
	r.reg.image("team/app", "fraction", imgOpts{mutate: set(1.5, false)})
	for _, tag := range []string{"negative", "overflow", "missing", "fraction"} {
		if got := answer(errOf(r.resolve("team/app", tag, ""))); got != "unsupported" {
			t.Errorf("%s answered %s, want unsupported", tag, got)
		}
	}
}

// @spec REG-RES-020
func TestAnImageOverALimitIsRefusedAndNamesWhich(t *testing.T) {
	l1, l2, l3 := gzLayer("a"), gzLayer("b"), gzLayer("c")
	limit := func(which string, v registry.Limits, layers []layer) error {
		r := newRig(t, func(o *rigOpts) { o.limits = v })
		r.reg.image("team/app", "1", imgOpts{layers: layers})
		err := errOf(r.resolve("team/app", "1", ""))
		if got := answer(err); got != "over a limit" {
			t.Errorf("%s answered %s, want over a limit", which, got)
		}
		return err
	}
	check := func(which string, err error) {
		var ie *image.ImageError
		if !asImage(err, &ie) || ie.Limit != which {
			t.Errorf("error %v names limit %v, want %s", err, ie, which)
		}
	}
	check("layers", limit("layers", registry.Limits{MaxLayers: 2}, []layer{l1, l2, l3}))
	check("layer_bytes", limit("layer_bytes", registry.Limits{MaxLayerBytes: int64(len(l1.data) - 1)}, []layer{l1}))
	check("image_bytes", limit("image_bytes", registry.Limits{MaxImageBytes: int64(len(l1.data) + len(l2.data) - 1)}, []layer{l1, l2}))

	// a layer that appears twice counts once, and the manifest and configuration count for nothing
	r := newRig(t, func(o *rigOpts) {
		o.limits = registry.Limits{MaxLayers: 1, MaxImageBytes: int64(len(l1.data))}
	})
	r.reg.image("team/app", "twice", imgOpts{layers: []layer{l1, l1}})
	if _, err := r.resolve("team/app", "twice", ""); err != nil {
		t.Errorf("a layer listed twice, at exactly the limits: %v", err)
	}
}

// @spec REG-RES-021
func TestAMissingManifestOrConfigurationIsNotFound(t *testing.T) {
	r := newRig(t)
	if got := answer(errOf(r.resolve("team/app", "nope", ""))); got != "not found" {
		t.Errorf("a missing manifest answered %s", got)
	}
	b := r.reg.image("team/app", "1", imgOpts{})
	r.reg.mu.Lock()
	delete(r.reg.blobs, b.configDigest)
	r.reg.mu.Unlock()
	if got := answer(errOf(r.resolve("team/app", "1", ""))); got != "not found" {
		t.Errorf("a missing configuration answered %s", got)
	}
}

// @spec REG-RES-022, REG-RES-023
func TestAnUnavailableRegistryIsRetriedWithBackoffAndThenReported(t *testing.T) {
	cases := map[string]func(w http.ResponseWriter, r *http.Request) bool{
		"503": func(w http.ResponseWriter, r *http.Request) bool {
			http.Error(w, registryText, http.StatusServiceUnavailable)
			return true
		},
		"429": func(w http.ResponseWriter, r *http.Request) bool {
			http.Error(w, registryText, http.StatusTooManyRequests)
			return true
		},
		"401": nil,
		"cut": func(w http.ResponseWriter, r *http.Request) bool { panic(http.ErrAbortHandler) },
		"junk": func(w http.ResponseWriter, r *http.Request) bool {
			_, _ = w.Write([]byte("<html>not a manifest</html>"))
			return true
		},
	}
	for name, hook := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.reg.image("team/app", "1", imgOpts{})
			if name == "401" {
				r.reg.basicPass = "changed"
			} else {
				r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
					if strings.Contains(req.URL.Path, "/manifests/") {
						return hook(w, req)
					}
					return false
				})
			}
			err := errOf(r.resolve("team/app", "1", ""))
			if got := answer(err); got != "unavailable" {
				t.Fatalf("answered %s, want unavailable", got)
			}
			if err != nil && strings.Contains(err.Error(), registryText) {
				t.Errorf("the registry's own text is in the error %q", err)
			}
			switch name {
			case "503", "429", "cut":
				if n := manifestRequests(r); n != 4 {
					t.Errorf("%d manifest requests, want 1 and 3 retries", n)
				}
				want := []time.Duration{100 * time.Millisecond, 300 * time.Millisecond, 900 * time.Millisecond}
				if got := r.slept(); !slices.Equal(got, want) {
					t.Errorf("waited %v, want %v", got, want)
				}
			}
		})
	}
}

// @spec REG-RES-023
func TestARetryAfterIsHonoredWhenItFitsAndNotWhenItDoesNot(t *testing.T) {
	r := newRig(t)
	r.reg.image("team/app", "1", imgOpts{})
	var first atomic.Bool
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.Contains(req.URL.Path, "/manifests/") && first.CompareAndSwap(false, true) {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}
		return false
	})
	if _, err := r.resolve("team/app", "1", ""); err != nil {
		t.Fatal(err)
	}
	if got := r.slept(); !slices.Equal(got, []time.Duration{2 * time.Second}) {
		t.Errorf("waited %v, want the 2 seconds the registry asked for", got)
	}

	r2 := newRig(t)
	r2.reg.image("team/app", "1", imgOpts{})
	r2.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.Contains(req.URL.Path, "/manifests/") {
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}
		return false
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := r2.client.Resolve(ctx, r2.ref("team/app", "1"), "")
	if got := answer(err); got != "unavailable" {
		t.Errorf("answered %s, want unavailable", got)
	}
	for _, d := range r2.slept() {
		if d > 5*time.Second {
			t.Errorf("waited %v, longer than the caller allows", d)
		}
	}
}

// @spec REG-RES-023
func TestWrongContentIsRetriedAtResolving(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "", imgOpts{})
	other := r.reg.image("team/other", "", imgOpts{layers: []layer{gzLayer("x")}})
	var served atomic.Int32
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, "/manifests/"+b.digest) && served.Add(1) == 1 {
			w.Header().Set("Content-Type", ociManifest)
			_, _ = w.Write(other.manifest)
			return true
		}
		return false
	})
	got, err := r.client.Resolve(context.Background(), image.Reference{Registry: r.host, Repository: "team/app", Digest: b.digest}, "")
	if err != nil || got.Digest != b.digest {
		t.Errorf("resolved %+v, %v, want the second, correct answer", got, err)
	}
}

// @spec REG-RES-024
func TestResolvingStopsWhenItsTimeEndsAndRetriesNothingMore(t *testing.T) {
	r := newRig(t)
	r.reg.image("team/app", "1", imgOpts{})
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.Contains(req.URL.Path, "/manifests/") {
			<-req.Context().Done()
			return true
		}
		return false
	})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	began := time.Now()
	err := errOf(r.client.Resolve(ctx, r.ref("team/app", "1"), ""))
	if got := answer(err); got != "unavailable" {
		t.Errorf("answered %s, want unavailable", got)
	}
	if d := time.Since(began); d > 3*time.Second {
		t.Errorf("took %v to stop, want it prompt", d)
	}
	if n := manifestRequests(r); n != 1 {
		t.Errorf("%d manifest requests, want no retry after the time ended", n)
	}
}
