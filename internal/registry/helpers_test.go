package registry_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/tgrecojr/whalewatch/internal/image"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/registry"
)

const (
	ociManifest    = "application/vnd.oci.image.manifest.v1+json"
	ociIndex       = "application/vnd.oci.image.index.v1+json"
	ociConfig      = "application/vnd.oci.image.config.v1+json"
	ociLayerGzip   = "application/vnd.oci.image.layer.v1.tar+gzip"
	ociLayerTar    = "application/vnd.oci.image.layer.v1.tar"
	ociLayerZstd   = "application/vnd.oci.image.layer.v1.tar+zstd"
	dockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	dockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	dockerConfig   = "application/vnd.docker.container.image.v1+json"
	dockerLayerGz  = "application/vnd.docker.image.rootfs.diff.tar.gzip"
	password       = "hunter2-password"
	registryText   = "SECRET-REGISTRY-TEXT"
)

func sum(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }

// routes sends every connection to the in-process server that stands for its
// host name, so that tests can use any host names and need no real address.
type routes struct {
	mu sync.Mutex
	m  map[string]string
}

func (rt *routes) add(host, addr string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.m == nil {
		rt.m = map[string]string{}
	}
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	rt.m[host] = addr
}

func (rt *routes) transport() http.RoundTripper {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			rt.mu.Lock()
			real, ok := rt.m[addr]
			rt.mu.Unlock()
			if !ok {
				return nil, fmt.Errorf("no route to %s", addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, real)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // the stand-in servers' certificate names no test host
	}
}

type stored struct {
	contentType string
	body        []byte
}

type seen struct{ Method, Path, Auth string }

// @spec REG-TEST-001
//
// fake is an in-process registry. A test fills it with images it builds and can
// make it fail in any way by setting intercept.
type fake struct {
	t    *testing.T
	host string
	srv  *httptest.Server

	mu        sync.Mutex
	manifests map[string]stored // repository + "|" + tag or digest
	blobs     map[string][]byte
	requests  []seen
	conns     atomic.Int32 // connections opened

	basicUser, basicPass string // when set, requests need these
	bearer               string // when set, requests need this token
	realm                string // the token service named in the challenge
	intercept            func(w http.ResponseWriter, r *http.Request) bool
}

func newFake(t *testing.T, rt *routes, host string) *fake {
	t.Helper()
	f := &fake{t: t, host: host, manifests: map[string]stored{}, blobs: map[string][]byte{}}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			f.conns.Add(1)
		}
	}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	rt.add(host, f.srv.Listener.Addr().String())
	return f
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, seen{r.Method, r.URL.Path, r.Header.Get("Authorization")})
	hook := f.intercept
	f.mu.Unlock()
	if hook != nil && hook(w, r) {
		return
	}
	got := r.Header.Get("Authorization")
	switch {
	case f.basicUser != "" && got != "Basic "+basic(f.basicUser, f.basicPass):
		w.Header().Set("WWW-Authenticate", `Basic realm="fake"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	case f.bearer != "" && got != "Bearer "+f.bearer:
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q,service="fake"`, f.realm))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v2/")
	if r.URL.Path == "/v2/" || r.URL.Path == "/v2" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if repo, ref, ok := strings.Cut(path, "/manifests/"); ok {
		f.mu.Lock()
		m, found := f.manifests[repo+"|"+ref]
		f.mu.Unlock()
		if !found {
			http.Error(w, `{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", m.contentType)
		w.Header().Set("Docker-Content-Digest", sum(m.body))
		if r.Method != http.MethodHead {
			_, _ = w.Write(m.body)
		}
		return
	}
	if _, digest, ok := strings.Cut(path, "/blobs/"); ok {
		f.mu.Lock()
		b, found := f.blobs[digest]
		f.mu.Unlock()
		if !found {
			http.Error(w, `{"errors":[{"code":"BLOB_UNKNOWN"}]}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if r.Method != http.MethodHead {
			_, _ = w.Write(b)
		}
		return
	}
	http.NotFound(w, r)
}

func basic(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

func (f *fake) count(match func(seen) bool) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, s := range f.requests {
		if match(s) {
			n++
		}
	}
	return n
}

func (f *fake) blobRequests(digest string) int {
	return f.count(func(s seen) bool {
		return s.Method == http.MethodGet && strings.HasSuffix(s.Path, "/blobs/"+digest)
	})
}

func (f *fake) anyBlobRequests() int {
	return f.count(func(s seen) bool { return strings.Contains(s.Path, "/blobs/") })
}

func (f *fake) setIntercept(h func(w http.ResponseWriter, r *http.Request) bool) {
	f.mu.Lock()
	f.intercept = h
	f.mu.Unlock()
}

func (f *fake) putManifest(repo, ref, contentType string, body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.manifests[repo+"|"+ref] = stored{contentType, body}
	f.manifests[repo+"|"+sum(body)] = stored{contentType, body}
}

func (f *fake) putBlob(b []byte) string {
	d := sum(b)
	f.mu.Lock()
	f.blobs[d] = b
	f.mu.Unlock()
	return d
}

// tarFile makes the content of a small tar archive.
func tarFile(name, body string) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	return buf.Bytes()
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

func zst(b []byte) []byte {
	var buf bytes.Buffer
	zw, _ := zstd.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

// layer is one layer as it is stored, with the media type it is labeled with.
type layer struct {
	data      []byte
	mediaType string
}

func gzLayer(name string) layer {
	return layer{gz(tarFile(name, "content of "+name)), ociLayerGzip}
}

type imgOpts struct {
	platform     string // "linux/amd64" when empty
	layers       []layer
	manifestType string
	configType   string
	mutate       func(manifest map[string]any)
	configExtra  map[string]any
}

// built is an image a test put in the fake.
type built struct {
	digest, configDigest string
	manifest, config     []byte
	layers               []layer
	layerDigests         []string
}

func (o imgOpts) split() (osName, arch, variant string) {
	p := o.platform
	if p == "" {
		p = "linux/amd64"
	}
	parts := strings.Split(p, "/")
	osName, arch = parts[0], parts[1]
	if len(parts) > 2 {
		variant = parts[2]
	}
	return
}

// image puts an image manifest, its configuration, and its layers in the
// registry under tag (and always under its digest).
func (f *fake) image(repo, tag string, o imgOpts) *built {
	f.t.Helper()
	if o.layers == nil {
		o.layers = []layer{gzLayer("a"), gzLayer("b")}
	}
	if o.manifestType == "" {
		o.manifestType = ociManifest
	}
	if o.configType == "" {
		o.configType = ociConfig
	}
	osName, arch, variant := o.split()
	cfg := map[string]any{"os": osName, "architecture": arch, "rootfs": map[string]any{"type": "layers"}}
	if variant != "" {
		cfg["variant"] = variant
	}
	for k, v := range o.configExtra {
		cfg[k] = v
	}
	configBytes, _ := json.Marshal(cfg)
	b := &built{config: configBytes, layers: o.layers}
	b.configDigest = f.putBlob(configBytes)
	var descs []any
	for _, l := range o.layers {
		d := f.putBlob(l.data)
		b.layerDigests = append(b.layerDigests, d)
		descs = append(descs, map[string]any{"mediaType": l.mediaType, "digest": d, "size": len(l.data)})
	}
	m := map[string]any{
		"schemaVersion": 2,
		"mediaType":     o.manifestType,
		"config":        map[string]any{"mediaType": o.configType, "digest": b.configDigest, "size": len(configBytes)},
		"layers":        descs,
	}
	if o.mutate != nil {
		o.mutate(m)
	}
	b.manifest, _ = json.Marshal(m)
	b.digest = sum(b.manifest)
	ct, _ := m["mediaType"].(string)
	f.putManifest(repo, tag, ct, b.manifest)
	return b
}

type idxEntry struct {
	digest, mediaType, platform string
	size                        int
	annotations                 map[string]string
}

func entry(b *built, platform string) idxEntry {
	return idxEntry{digest: b.digest, mediaType: ociManifest, platform: platform, size: len(b.manifest)}
}

// index puts an index of entries under tag and returns its digest.
func (f *fake) index(repo, tag string, mediaType string, entries ...idxEntry) string {
	f.t.Helper()
	var ms []any
	for _, e := range entries {
		m := map[string]any{"mediaType": e.mediaType, "digest": e.digest, "size": e.size}
		if e.platform != "" {
			parts := strings.Split(e.platform, "/")
			p := map[string]any{"os": parts[0], "architecture": parts[1]}
			if len(parts) > 2 {
				p["variant"] = parts[2]
			}
			m["platform"] = p
		}
		if e.annotations != nil {
			m["annotations"] = e.annotations
		}
		ms = append(ms, m)
	}
	body, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediaType, "manifests": ms})
	f.putManifest(repo, tag, mediaType, body)
	return sum(body)
}

// syncBuffer collects log lines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type rigOpts struct {
	host       string
	kind       string // "basic" when empty
	region     string
	tokenHosts []string
	limits     registry.Limits
	ecr        registry.ECRAuth
	now        func() time.Time
	extra      []map[string]any // more entries of the configuration file
	stall      time.Duration    // how long a body may send nothing
}

// rig is a client wired to a fake registry.
type rig struct {
	t      *testing.T
	routes *routes
	reg    *fake
	client *registry.Client
	out    *syncBuffer
	host   string
	cfg    string // path of the configuration file
	dir    string // where credential files are

	mu     sync.Mutex
	sleeps []time.Duration
}

func newRig(t *testing.T, mods ...func(*rigOpts)) *rig {
	t.Helper()
	o := rigOpts{host: "registry.test", kind: "basic"}
	for _, m := range mods {
		m(&o)
	}
	r := &rig{t: t, routes: &routes{}, out: &syncBuffer{}, host: o.host, dir: t.TempDir()}
	r.reg = newFake(t, r.routes, o.host)
	entry := map[string]any{"host": o.host, "kind": o.kind}
	switch o.kind {
	case "basic":
		entry["username_file"] = r.writeFile("username", "svc")
		entry["password_file"] = r.writeFile("password", password)
		r.reg.basicUser, r.reg.basicPass = "svc", password
	case "ecr":
		if o.region != "" {
			entry["region"] = o.region
		}
	}
	if o.tokenHosts != nil {
		entry["token_hosts"] = o.tokenHosts
	}
	entries := append([]map[string]any{entry}, o.extra...)
	r.cfg = r.writeConfig(entries...)
	r.client = r.newClient(o)
	return r
}

func (r *rig) writeFile(name, content string) string {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
	return p
}

func (r *rig) writeConfig(entries ...map[string]any) string {
	r.t.Helper()
	b, _ := json.Marshal(map[string]any{"registries": entries})
	return r.writeFile("registries.json", string(b))
}

func (r *rig) newClient(o rigOpts) *registry.Client {
	r.t.Helper()
	cfg, err := registry.LoadConfig(r.cfg)
	if err != nil {
		r.t.Fatalf("the configuration was refused: %v", err)
	}
	log := logging.New(logging.Config{Out: r.out, Service: logging.ServiceWorker, Version: "1.2.3", Instance: "worker-7"})
	return registry.New(registry.Options{
		Config: cfg, Limits: o.limits, Transport: r.routes.transport(), ECR: o.ecr, Log: log, Now: o.now, Stall: o.stall,
		Sleep: func(ctx context.Context, d time.Duration) {
			r.mu.Lock()
			r.sleeps = append(r.sleeps, d)
			r.mu.Unlock()
		},
	})
}

func (r *rig) slept() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Duration(nil), r.sleeps...)
}

// events are the log lines of one kind.
func (r *rig) events(name string) []map[string]any {
	r.t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(r.out.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			r.t.Fatalf("log line is not JSON: %q", line)
		}
		if m["event"] == name {
			out = append(out, m)
		}
	}
	return out
}

func (r *rig) ref(repo, tag string) image.Reference {
	return image.Reference{Registry: r.host, Repository: repo, Tag: tag}
}

func (r *rig) resolve(repo, tag, platform string) (image.Resolved, error) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return r.client.Resolve(ctx, r.ref(repo, tag), platform)
}

func (r *rig) target(repo string, b *built, platform string) jobs.Target {
	if platform == "" {
		platform = "linux/amd64"
	}
	return jobs.Target{Registry: r.host, Repository: repo, Reference: "tag", Digest: b.digest, Platform: platform}
}

// pull pulls into a new directory and returns it.
func (r *rig) pull(repo string, b *built, platform string) (string, error) {
	r.t.Helper()
	dir := filepath.Join(r.t.TempDir(), "layout")
	if err := os.Mkdir(dir, 0o755); err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return dir, r.client.Pull(ctx, r.target(repo, b, platform), dir)
}

// answer names how a resolve ended.
func answer(err error) string {
	var pe *image.PlatformError
	var ie *image.ImageError
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, image.ErrImageNotFound):
		return "not found"
	case errors.As(err, &pe) && pe.Required:
		return "platform required"
	case errors.As(err, &pe):
		return "platform unavailable"
	case errors.As(err, &ie) && ie.Limit != "":
		return "over a limit"
	case errors.As(err, &ie):
		return "unsupported"
	default:
		return "unavailable"
	}
}

// pulled is how a pull ended: the kind and the stage's error code.
func pulled(t *testing.T, err error) (image.PullKind, logging.ErrorCode) {
	t.Helper()
	var pe *image.PullError
	if !errors.As(err, &pe) {
		t.Fatalf("pull ended with %v, want a *image.PullError", err)
	}
	return pe.Kind, pe.Code
}

func wantPull(t *testing.T, err error, kind image.PullKind, code logging.ErrorCode) {
	t.Helper()
	k, c := pulled(t, err)
	if k != kind || c != code {
		t.Errorf("pull failed as kind %d code %q, want kind %d code %q (%v)", k, c, kind, code, err)
	}
}

// layout is what a pull left in a directory.
type layout struct {
	index struct {
		Manifests []struct {
			MediaType   string            `json:"mediaType"`
			Digest      string            `json:"digest"`
			Size        int64             `json:"size"`
			Platform    map[string]any    `json:"platform"`
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	blobs map[string]int
}

func readLayout(t *testing.T, dir string) layout {
	t.Helper()
	var l layout
	l.blobs = map[string]int{}
	marker, err := os.ReadFile(filepath.Join(dir, "oci-layout"))
	if err != nil || !strings.Contains(string(marker), `"imageLayoutVersion"`) {
		t.Fatalf("no oci-layout file: %v %q", err, marker)
	}
	idx, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatalf("no index.json: %v", err)
	}
	if err := json.Unmarshal(idx, &l.index); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "blobs", "sha256"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, "blobs", "sha256", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if got := sum(b); got != "sha256:"+e.Name() {
			t.Errorf("blob file %s holds content with digest %s", e.Name(), got)
		}
		l.blobs["sha256:"+e.Name()] = len(b)
	}
	return l
}

func isEmptyDir(t *testing.T, dir string) bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(entries) == 0
}

func errOf[T any](_ T, err error) error { return err }

func api2(host, repo, tag string) image.Reference {
	return image.Reference{Registry: host, Repository: repo, Tag: tag}
}

// pullFrom pulls an image from the named registry's host into a new directory.
func (r *rig) pullFrom(host, repo string, b *built) (string, error) {
	r.t.Helper()
	dir := filepath.Join(r.t.TempDir(), "layout")
	if err := os.Mkdir(dir, 0o755); err != nil {
		r.t.Fatal(err)
	}
	target := r.target(repo, b, "")
	target.Registry = host
	return dir, r.client.Pull(context.Background(), target, dir)
}

// httptestPlain starts a server that speaks plain HTTP and counts requests.
func httptestPlain(t *testing.T, n *atomic.Int32) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1) }))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func asPlatform(err error, target **image.PlatformError) bool { return errors.As(err, target) }
func asImage(err error, target **image.ImageError) bool       { return errors.As(err, target) }

func asPullError(err error, target **image.PullError) bool { return errors.As(err, target) }

func isContextErr(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

func logCode(c string) logging.ErrorCode { return logging.ErrorCode(c) }

func (r *rig) resolveWith(ctx context.Context) error {
	return errOf(r.client.Resolve(ctx, r.ref("team/app", "1"), ""))
}
