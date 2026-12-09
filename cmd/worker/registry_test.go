package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/jobs"
)

const registryHost = "registry.test"

// image is a registry the worker can pull one small image from, and the target
// that names it. The worker refuses to connect to a loopback address, so the
// transport it is given sends this host name to the stand-in server.
type image struct {
	target    jobs.Target
	transport http.RoundTripper
}

func digestOf(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }

func newImage(t *testing.T) image {
	t.Helper()
	return newImageWith(t, map[string]string{"hello.txt": "hello\n"})
}

// newImageWith is newImage for an image whose one layer holds the files given.
func newImageWith(t *testing.T, files map[string]string) image {
	t.Helper()
	var layer, plain bytes.Buffer
	gzw := gzip.NewWriter(&layer)
	tw := tar.NewWriter(io.MultiWriter(gzw, &plain))
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		body := []byte(files[name])
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(map[string]any{"os": "linux", "architecture": "amd64", "rootfs": map[string]any{"type": "layers", "diff_ids": []string{digestOf(plain.Bytes())}}})
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digestOf(config), "size": len(config)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": digestOf(layer.Bytes()), "size": layer.Len()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mdigest := digestOf(manifest)
	blobs := map[string][]byte{digestOf(config): config, digestOf(layer.Bytes()): layer.Bytes()}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/" || r.URL.Path == "/v2":
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(r.URL.Path, "/v2/app/manifests/"):
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			w.Header().Set("Docker-Content-Digest", mdigest)
			_, _ = w.Write(manifest) //nolint:errcheck // a test server
		case strings.HasPrefix(r.URL.Path, "/v2/app/blobs/"):
			b, ok := blobs[strings.TrimPrefix(r.URL.Path, "/v2/app/blobs/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b) //nolint:errcheck // a test server
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // the stand-in's certificate names no test host
	}
	return image{
		target:    jobs.Target{Registry: registryHost, Repository: "app", Reference: "v1", Digest: mdigest, Platform: "linux/amd64"},
		transport: transport,
	}
}
