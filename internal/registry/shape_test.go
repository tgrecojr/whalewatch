package registry_test

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/image"
)

func (f *fake) manifestRequests() int {
	return f.count(func(s seen) bool { return strings.Contains(s.Path, "/manifests/") })
}

// @spec REG-RES-026
func TestAnIndexEntryWhoseDigestIsNotSha256IsUnsupported(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	for name, digest := range map[string]string{
		"a tag":          "latest",
		"another repo":   "../../other-team/app/manifests/prod",
		"sha512":         "sha512:" + hex + hex,
		"upper-case hex": "sha256:" + strings.ToUpper(hex),
		"too short":      "sha256:abcd",
		"a query":        "sha256:" + hex + "?x=1",
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			other := r.reg.image("other-team/app", "prod", imgOpts{})
			r.reg.putManifest("team/app", "latest", ociManifest, other.manifest)
			r.reg.index("team/app", "1", ociIndex, idxEntry{digest: digest, mediaType: ociManifest, platform: "linux/amd64", size: 100})
			err := errOf(r.resolve("team/app", "1", ""))
			if got := answer(err); got != "unsupported" {
				t.Errorf("answered %s (%v), want unsupported", got, err)
			}
			if n := r.reg.manifestRequests(); n != 1 {
				t.Errorf("%d manifest requests, want only the index's: no request is made with such a digest", n)
			}
		})
	}
}

// @spec REG-RES-030, REG-PULL-021
func TestOnlyASha256DigestIsAskedFor(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{})
	for _, digest := range []string{"sha512:" + strings.Repeat("ab", 64), "sha256:" + strings.ToUpper(b.digest[7:]), "../x", "sha256:abc"} {
		ref := r.ref("team/app", "1")
		ref.Digest = digest
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		if got := answer(errOf(r.client.Resolve(ctx, ref, ""))); got != "unavailable" {
			t.Errorf("resolving %q answered %s, want unavailable", digest, got)
		}
		dir := filepath.Join(t.TempDir(), "layout")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		target := r.target("team/app", b, "")
		target.Digest = digest
		wantPull(t, r.client.Pull(ctx, target, dir), image.PullFailed, "REGISTRY_CONTENT_INVALID")
		cancel()
		if !isEmptyDir(t, dir) {
			t.Errorf("pulling %q left files behind", digest)
		}
	}
	if n := r.reg.count(func(seen) bool { return true }); n != 0 {
		t.Errorf("%d requests were made with digests that are not sha256, want none", n)
	}
}

// @spec REG-RES-027
func TestAPlatformThatIsNotMadeOfNamesIsUnsupported(t *testing.T) {
	long := strings.Repeat("a", 33)
	for name, cfg := range map[string]map[string]any{
		"a slash in the operating system": {"os": "a/b"},
		"a space":                         {"os": "li nux"},
		"too long":                        {"architecture": long},
		"a variant with a slash":          {"variant": "v7/x"},
		"markup":                          {"os": "<script>"},
		"a control character":             {"architecture": "amd64\n"},
	} {
		t.Run("configuration: "+name, func(t *testing.T) {
			r := newRig(t)
			r.reg.image("team/app", "1", imgOpts{configExtra: cfg})
			err := errOf(r.resolve("team/app", "1", ""))
			if got := answer(err); got != "unsupported" {
				t.Errorf("answered %s (%v), want unsupported", got, err)
			}
		})
	}
	for name, platform := range map[string]string{
		"a space":  "li nux/amd64",
		"too long": "linux/" + long,
		"markup":   "linux/amd64/<b>",
	} {
		t.Run("index: "+name, func(t *testing.T) {
			r := newRig(t)
			a := r.reg.image("team/app", "a", imgOpts{})
			b := r.reg.image("team/app", "b", imgOpts{platform: "linux/arm64"})
			r.reg.index("team/app", "1", ociIndex, entry(a, platform), entry(b, "linux/arm64"))
			for _, want := range []string{"", "linux/arm64"} {
				err := errOf(r.resolve("team/app", "1", want))
				if got := answer(err); got != "unsupported" {
					t.Errorf("asking for %q answered %s (%v), want unsupported", want, got, err)
				}
			}
		})
	}
	t.Run("upper case is a name", func(t *testing.T) {
		r := newRig(t)
		r.reg.image("team/app", "1", imgOpts{configExtra: map[string]any{"os": "Linux", "architecture": "AMD64"}})
		got, err := r.resolve("team/app", "1", "")
		if err != nil || got.Platform != "linux/amd64" {
			t.Errorf("resolved %q (%v), want linux/amd64", got.Platform, err)
		}
	})
	t.Run("more platforms than an index may have", func(t *testing.T) {
		r := newRig(t)
		a := r.reg.image("team/app", "a", imgOpts{})
		var entries []idxEntry
		for i := 0; i < 129; i++ {
			entries = append(entries, entry(a, fmt.Sprintf("linux/arch%d", i)))
		}
		r.reg.index("team/app", "1", ociIndex, entries...)
		if got := answer(errOf(r.resolve("team/app", "1", "linux/arch1"))); got != "unsupported" {
			t.Errorf("answered %s, want unsupported", got)
		}
		r.reg.index("team/app", "2", ociIndex, entries[:128]...)
		if got := answer(errOf(r.resolve("team/app", "2", ""))); got != "platform required" {
			t.Errorf("an index of 128 platforms answered %s, want platform required", got)
		}
	})
}

// @spec REG-RES-028
func TestAPlatformAskedForThatIsNotOneIsAnsweredWithoutARequest(t *testing.T) {
	r := newRig(t)
	r.reg.image("team/app", "1", imgOpts{})
	for _, want := range []string{"linux", "linux/amd64/v1/x", "li nux/amd64", "linux/" + strings.Repeat("a", 33), "linux//v8", "/amd64"} {
		err := errOf(r.resolve("team/app", "1", want))
		var pe *image.PlatformError
		if !asPlatform(err, &pe) || pe.Required || len(pe.Available) != 0 {
			t.Errorf("asking for %q ended with %v, want the platform not available with nothing listed", want, err)
		}
	}
	if n := r.reg.count(func(seen) bool { return true }); n != 0 {
		t.Errorf("%d requests were made for platforms that cannot exist, want none", n)
	}
}

// @spec REG-RES-029, REG-PULL-003
func TestAVariantThatOnlyTheIndexOrTheConfigurationStatesIsTheImages(t *testing.T) {
	t.Run("only the index states it", func(t *testing.T) {
		r := newRig(t)
		arm := r.reg.image("team/app", "arm", imgOpts{platform: "linux/arm"})
		amd := r.reg.image("team/app", "amd", imgOpts{})
		r.reg.index("team/app", "1", ociIndex, entry(arm, "linux/arm/v7"), entry(amd, "linux/amd64"))
		got, err := r.resolve("team/app", "1", "linux/arm/v7")
		if err != nil || got.Platform != "linux/arm/v7" || got.Digest != arm.digest {
			t.Fatalf("resolved %+v (%v), want linux/arm/v7 at %s", got, err, arm.digest)
		}
		if _, err := r.pull("team/app", arm, "linux/arm/v7"); err != nil {
			t.Errorf("the image resolved as linux/arm/v7 could not be pulled as that: %v", err)
		}
		if got := answer(errOf(r.resolve("team/app", "1", "linux/arm"))); got != "platform unavailable" {
			t.Errorf("asking for linux/arm answered %s, want platform unavailable: the index has linux/arm/v7", got)
		}
	})
	t.Run("only the configuration states it", func(t *testing.T) {
		r := newRig(t)
		arm := r.reg.image("team/app", "arm", imgOpts{platform: "linux/arm/v7"})
		amd := r.reg.image("team/app", "amd", imgOpts{})
		r.reg.index("team/app", "1", ociIndex, entry(arm, "linux/arm"), entry(amd, "linux/amd64"))
		got, err := r.resolve("team/app", "1", "linux/arm")
		if err != nil || got.Platform != "linux/arm/v7" {
			t.Fatalf("resolved %+v (%v), want linux/arm/v7", got, err)
		}
		if _, err := r.pull("team/app", arm, got.Platform); err != nil {
			t.Errorf("the image could not be pulled as the platform it resolved to: %v", err)
		}
	})
	t.Run("they state different ones", func(t *testing.T) {
		r := newRig(t)
		arm := r.reg.image("team/app", "arm", imgOpts{platform: "linux/arm/v6"})
		r.reg.index("team/app", "1", ociIndex, entry(arm, "linux/arm/v7"))
		err := errOf(r.resolve("team/app", "1", "linux/arm/v7"))
		var pe *image.PlatformError
		if !asPlatform(err, &pe) || len(pe.Available) != 1 || pe.Available[0] != "linux/arm/v6" {
			t.Errorf("ended with %v, want the platform not available with linux/arm/v6", err)
		}
	})
	t.Run("they state different architectures", func(t *testing.T) {
		r := newRig(t)
		arm := r.reg.image("team/app", "arm", imgOpts{platform: "linux/arm64"})
		r.reg.index("team/app", "1", ociIndex, entry(arm, "linux/amd64"))
		if got := answer(errOf(r.resolve("team/app", "1", ""))); got != "platform unavailable" {
			t.Errorf("answered %s, want platform unavailable", got)
		}
	})
	t.Run("a job's variant that the configuration contradicts", func(t *testing.T) {
		r := newRig(t)
		arm := r.reg.image("team/app", "arm", imgOpts{platform: "linux/arm/v6"})
		_, err := r.pull("team/app", arm, "linux/arm/v7")
		wantPull(t, err, image.PullFailed, "REGISTRY_CONTENT_INVALID")
	})
}

// tarWith makes an uncompressed archive of one file whose header takes format.
func tarWith(t *testing.T, format tar.Format, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	h := &tar.Header{Name: name, Mode: 0o644, Size: 5, Typeflag: tar.TypeReg, Format: format}
	if format == tar.FormatPAX {
		h.ModTime = time.Date(2026, 1, 1, 0, 0, 0, 123456789, time.UTC) // a sub-second time needs an extended header
	}
	if err := tw.WriteHeader(h); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte("hello"))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// @spec REG-PULL-007
func TestAnUncompressedLayerMayBeginWithAnyKindOfHeader(t *testing.T) {
	long := strings.Repeat("d/", 80) + "file"
	for name, data := range map[string][]byte{
		"an extended header":       tarWith(t, tar.FormatPAX, "file"),
		"a global extended header": globalHeaderTar(t),
		"a GNU long name":          tarWith(t, tar.FormatGNU, long),
		"an empty archive":         make([]byte, 1024),
		"an ordinary header":       tarFile("file", "hello"),
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			b := r.reg.image("team/app", "1", imgOpts{layers: []layer{{data, ociLayerTar}}})
			if _, err := r.pull("team/app", b, ""); err != nil {
				t.Errorf("a valid uncompressed layer was refused: %v", err)
			}
		})
	}
	for name, data := range map[string][]byte{
		"not an archive":           bytes.Repeat([]byte("not a tar archive at all. "), 40),
		"a header with a bad sum":  corrupt(tarFile("file", "hello")),
		"shorter than one block":   []byte("short"),
		"gzip labeled as a tar":    gz(tarFile("file", "hello")),
		"zeros and then something": append(make([]byte, 100), bytes.Repeat([]byte{1}, 500)...),
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			b := r.reg.image("team/app", "1", imgOpts{layers: []layer{{data, ociLayerTar}}})
			_, err := r.pull("team/app", b, "")
			wantPull(t, err, image.PullFormatUnsupported, "IMAGE_FORMAT_UNSUPPORTED")
		})
	}
}

func globalHeaderTar(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": "abc"}}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "file", Mode: 0o644, Size: 5, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte("hello"))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func corrupt(archive []byte) []byte {
	out := append([]byte(nil), archive...)
	out[0] ^= 0x55 // the name no longer matches the header's checksum
	return out
}

// @spec REG-PULL-008
func TestTheLayoutNamesAManifestThatStatesNoTypeByTheTypeItWasReadAs(t *testing.T) {
	r := newRig(t)
	b := r.reg.image("team/app", "1", imgOpts{mutate: func(m map[string]any) { delete(m, "mediaType") }})
	r.reg.putManifest("team/app", "1", ociManifest, b.manifest)
	dir, err := r.pull("team/app", b, "")
	if err != nil {
		t.Fatal(err)
	}
	l := readLayout(t, dir)
	if got := l.index.Manifests[0].MediaType; got != ociManifest {
		t.Errorf("index.json names the manifest as %q, want %q, the type its response gave", got, ociManifest)
	}
}

// @spec REG-PULL-022
func TestABodyThatStopsArrivingIsCutOffAndRetried(t *testing.T) {
	r := newRig(t, func(o *rigOpts) { o.stall = 150 * time.Millisecond })
	data := bytes.Repeat([]byte("0123456789abcdef"), 64<<10/16*4)
	b := r.reg.image("team/app", "1", imgOpts{layers: []layer{{gz(data), ociLayerGzip}}})
	d := b.layerDigests[0]
	var stalled atomic.Int32
	r.reg.setIntercept(func(w http.ResponseWriter, req *http.Request) bool {
		if !strings.HasSuffix(req.URL.Path, d) || stalled.Add(1) > 1 {
			return false
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(b.layers[0].data)))
		_, _ = w.Write(b.layers[0].data[:16])
		w.(http.Flusher).Flush()
		select { // an open connection that sends nothing more
		case <-req.Context().Done():
		case <-time.After(20 * time.Second):
		}
		return true
	})
	began := time.Now()
	if _, err := r.pull("team/app", b, ""); err != nil {
		t.Fatalf("the pull did not survive a body that stalled once: %v", err)
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Errorf("the pull took %v, want the stalled body cut off after the stall time", took)
	}
	if n := r.reg.blobRequests(d); n != 2 {
		t.Errorf("%d requests for the layer, want the stalled one and a retry", n)
	}
}
