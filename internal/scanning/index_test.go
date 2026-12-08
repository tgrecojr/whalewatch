package scanning

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// layer describes a layer's entries: a name ending in "/" is a directory, a
// value starting "-> " is a symbolic link, "=> " a hard link, else file content.
type layer map[string]string

// order keeps entries in a stable order so that a layer is reproducible.
func (l layer) order() []string {
	names := make([]string, 0, len(l))
	for name := range l {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func tarOf(t *testing.T, l layer) []byte {
	t.Helper()
	var buffer bytes.Buffer
	archive := tar.NewWriter(&buffer)
	for _, name := range l.order() {
		value := l[name]
		header := &tar.Header{Name: name, Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(len(value))}
		if target, ok := strings.CutPrefix(value, "-> "); ok {
			header.Typeflag, header.Linkname, header.Size, value = tar.TypeSymlink, target, 0, ""
		} else if target, ok := strings.CutPrefix(value, "=> "); ok {
			header.Typeflag, header.Linkname, header.Size, value = tar.TypeLink, target, 0, ""
		} else if strings.HasSuffix(name, "/") {
			header.Typeflag = tar.TypeDir
		}
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// imageOf writes an OCI layout with gzip layers, as a registry holds them.
func imageOf(t *testing.T, mediaType string, layers ...layer) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(data []byte) map[string]any {
		sum := sha256.Sum256(data)
		digest := hex.EncodeToString(sum[:])
		if err := os.WriteFile(filepath.Join(dir, "blobs", "sha256", digest), data, 0o600); err != nil {
			t.Fatal(err)
		}
		return map[string]any{"digest": "sha256:" + digest, "size": len(data)}
	}
	document := func(v any) []byte {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var descriptors, diffIDs []any
	for _, l := range layers {
		plain := tarOf(t, l)
		sum := sha256.Sum256(plain)
		diffIDs = append(diffIDs, "sha256:"+hex.EncodeToString(sum[:]))
		data := plain
		if strings.HasSuffix(mediaType, "zstd") {
			encoder, err := zstd.NewWriter(nil)
			if err != nil {
				t.Fatal(err)
			}
			data = encoder.EncodeAll(plain, nil)
		}
		if strings.HasSuffix(mediaType, "gzip") {
			var compressed bytes.Buffer
			writer := gzip.NewWriter(&compressed)
			if _, err := writer.Write(plain); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			data = compressed.Bytes()
		}
		entry := put(data)
		entry["mediaType"] = mediaType
		descriptors = append(descriptors, entry)
	}
	config := put(document(map[string]any{"os": "linux", "rootfs": map[string]any{"diff_ids": diffIDs}}))
	manifest := put(document(map[string]any{"config": config, "layers": descriptors}))
	if err := os.WriteFile(filepath.Join(dir, "index.json"),
		document(map[string]any{"manifests": []any{manifest}}), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

const gzipLayer = "application/vnd.oci.image.layer.v1.tar+gzip"

func indexOf(t *testing.T, layers ...layer) fileIndex {
	t.Helper()
	index, err := buildIndex(t.Context(), imageOf(t, gzipLayer, layers...))
	if err != nil {
		t.Fatal(err)
	}
	return index
}

// @spec SCAN-IDX-001
func TestIndexIsTheFinalFilesystem(t *testing.T) {
	index := indexOf(t,
		layer{
			"keep": "1", "gone": "1", "dir/": "", "dir/a": "1", "dir/b/c": "1",
			"opaque/old": "1", "replaced/": "", "replaced/inside": "1", "./dotted": "1", "/rooted": "1",
			"back": "1", "hard": "=> keep",
		},
		layer{
			".wh.gone": "", "dir/.wh.b": "", "opaque/.wh..wh..opq": "", "opaque/new": "1",
			"replaced": "now a file", ".wh.back": "",
		},
		layer{"back": "2", "../../escape": "1"},
	)
	want := []string{
		"/back", "/dir/a", "/dotted", "/escape", "/hard", "/keep", "/opaque/new", "/replaced", "/rooted",
	}
	if got := index.files(); !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// @spec SCAN-IDX-001
func TestIndexReadsEachLayerForm(t *testing.T) {
	for _, mediaType := range []string{
		gzipLayer,
		"application/vnd.oci.image.layer.v1.tar",
		"application/vnd.docker.image.rootfs.diff.tar.gzip",
		"application/vnd.oci.image.layer.v1.tar+zstd",
	} {
		index, err := buildIndex(t.Context(), imageOf(t, mediaType, layer{"a": "1"}))
		if err != nil || !slices.Equal(index.files(), []string{"/a"}) {
			t.Errorf("%s: %q %v", mediaType, index.files(), err)
		}
	}
}

// A layer that cannot be read fails the index rather than leaving files out.
//
// @spec SCAN-IDX-007
func TestIndexRefusesWhatItCannotRead(t *testing.T) {
	unknown := imageOf(t, "application/vnd.oci.image.layer.v1.tar+brotli", layer{"a": "1"})
	if _, err := buildIndex(t.Context(), unknown); err == nil {
		t.Errorf("an unknown layer type was accepted: %v", err)
	}
	damaged := imageOf(t, gzipLayer, layer{"a": "1"})
	blobs, err := filepath.Glob(filepath.Join(damaged, "blobs", "sha256", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, blob := range blobs {
		data, err := os.ReadFile(blob)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
			if err := os.WriteFile(blob, data[:len(data)/2], 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := buildIndex(t.Context(), damaged); err == nil {
		t.Errorf("a truncated layer was accepted: %v", err)
	}
}

// @spec SCAN-CAT-005
func TestIndexStopsAtTheDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := buildIndex(ctx, imageOf(t, gzipLayer, layer{"a": "1"}))
	if err == nil {
		t.Errorf("got %v", err)
	}
}

// @spec SCAN-IDX-002
func TestLinksAreFollowedInsideTheImage(t *testing.T) {
	index := indexOf(t, layer{
		"usr/lib/os-release": "ID=x",
		"etc/absolute":       "-> /usr/lib/os-release",
		"etc/relative":       "-> ../usr/lib/os-release",
		"etc/chain":          "-> relative",
		"lib":                "-> usr/lib",
		"loop-a":             "-> loop-b",
		"loop-b":             "-> loop-a",
		"dangling":           "-> /nowhere",
		// The host has these; the image does not.
		"etc/outside":  "-> ../../../../../../etc/hosts",
		"etc/hostname": "-> /etc/passwd",
	})
	for _, path := range []string{
		"/etc/absolute", "/etc/relative", "/etc/chain", "/lib/os-release", "/usr/lib/os-release",
	} {
		if !index.isFile(path) {
			t.Errorf("%s should lead to a file", path)
		}
	}
	for _, path := range []string{"/loop-a", "/dangling", "/etc/outside", "/etc/hostname", "/usr", "/absent"} {
		if index.isFile(path) {
			t.Errorf("%s should not lead to a file", path)
		}
	}
}

func catalogOf(t *testing.T, family, files string, artifacts ...artifact) catalog {
	t.Helper()
	distro := ""
	if family != "" {
		distro = `{"id": "` + family + `", "versionID": "1.2"}`
	}
	return mustSyft(t, syftDocument(distro, files, artifacts...))
}

func osPackage(typ string) artifact { return artifact{typ: typ, name: "base", version: "1"} }

// @spec SCAN-IDX-003
func TestReleaseFiles(t *testing.T) {
	for _, path := range []string{
		"etc/os-release", "usr/lib/os-release", "etc/lsb-release", "etc/debian_version", "etc/alpine-release",
		"etc/redhat-release", "etc/centos-release", "etc/system-release", "etc/arch-release",
	} {
		if got := operatingSystem(indexOf(t, layer{path: "x"}), catalogOf(t, "", "")); !got.HasReleaseFile {
			t.Errorf("%s was not counted", path)
		}
	}
	got := operatingSystem(indexOf(t, layer{"etc/other-release": "x", "app/etc/os-release": "x"}), catalogOf(t, "", ""))
	if got.HasReleaseFile || got.HasPackageDB {
		t.Errorf("got %+v", got)
	}
}

// @spec SCAN-IDX-004
func TestPackageDatabasePresence(t *testing.T) {
	present := []layer{
		{"var/lib/dpkg/status": "x"},
		{"var/lib/dpkg/status.d/libc6": "x"},
		{"lib/apk/db/installed": "x"},
		{"usr/lib/apk/db/installed": "x", "lib": "-> usr/lib"},
		{"var/lib/rpm/Packages": "x"},
		{"var/lib/rpm/Packages.db": "x"},
		{"var/lib/rpm/rpmdb.sqlite": "x"},
		{"usr/lib/sysimage/rpm/rpmdb.sqlite": "x"},
		{"var/lib/pacman/local/bash-5-1/desc": "x"},
	}
	for _, l := range present {
		if got := operatingSystem(indexOf(t, l), catalogOf(t, "", "")); !got.HasPackageDB {
			t.Errorf("%v was not counted", l.order())
		}
	}
	absent := layer{"var/lib/dpkg/info/x.list": "x", "var/lib/dpkg/status.d/libc6.md5sums": "x", "var/lib/rpm/.rpm.lock": "x", "var/lib/pacman/sync/core.db": "x"}
	if got := operatingSystem(indexOf(t, absent), catalogOf(t, "", "")); got.HasPackageDB {
		t.Errorf("counted %v", absent.order())
	}
	// A cataloged OS package shows a database even at a path not listed.
	if got := operatingSystem(indexOf(t, layer{"a": "1"}), catalogOf(t, "", "", osPackage("rpm"))); !got.HasPackageDB {
		t.Error("an OS package did not count")
	}
}

// A checksum list beside the entries is not the database, so failing to read a
// package from one says nothing about the database.
//
// @spec SCAN-IDX-005
func TestChecksumListIsNotTheDatabase(t *testing.T) {
	image := layer{"var/lib/dpkg/status.d/libc6": "x", "var/lib/dpkg/status.d/libc6.md5sums": "x"}
	cat := catalogOf(t, "debian", "", osPackage("deb"))
	cat.unread = []result.UnreadItem{{Path: "/var/lib/dpkg/status.d/libc6.md5sums", Reason: "r"}}
	if got := operatingSystem(indexOf(t, image), cat); !got.PackageDBReadable {
		t.Errorf("got %+v", got)
	}
}

// @spec SCAN-IDX-005, RESULT-INPUT-012
func TestPackageDatabaseReadability(t *testing.T) {
	dpkg := layer{"var/lib/dpkg/status": "x"}
	unread := func(path string) string {
		return `[{"location": {"path": "` + path + `"}, "unknowns": ["dpkg-db-cataloger: broken"]}]`
	}
	cases := []struct {
		what   string
		layer  layer
		family string
		files  string
		pkgs   []artifact
		want   bool
	}{
		{"a package of its type", dpkg, "debian", "", []artifact{osPackage("deb")}, true},
		{"no packages", dpkg, "debian", "", nil, false},
		{"packages of another type", dpkg, "debian", "", []artifact{osPackage("rpm")}, false},
		{"a read error on it", dpkg, "debian", unread("/var/lib/dpkg/status"), []artifact{osPackage("deb")}, false},
		{"an error elsewhere", dpkg, "debian", unread("/app/x"), []artifact{osPackage("deb")}, true},
		{"a distribution not in the table", dpkg, "raspbian", "", nil, true},
		{"unidentified", dpkg, "", "", nil, true},
		{"no database", layer{"a": "1"}, "debian", "", nil, false},
	}
	for _, c := range cases {
		got := operatingSystem(indexOf(t, c.layer), catalogOf(t, c.family, c.files, c.pkgs...))
		if got.PackageDBReadable != c.want {
			t.Errorf("%s: readable %v, want %v", c.what, got.PackageDBReadable, c.want)
		}
	}
	types := map[string]string{
		"debian": "deb", "ubuntu": "deb", "alpine": "apk", "wolfi": "apk", "chainguard": "apk", "arch": "alpm",
		"rhel": "rpm", "centos": "rpm", "rocky": "rpm", "almalinux": "rpm", "scientific": "rpm", "fedora": "rpm",
		"amzn": "rpm", "ol": "rpm", "photon": "rpm", "azurelinux": "rpm", "mariner": "rpm", "sles": "rpm",
	}
	for family, typ := range types {
		got := operatingSystem(indexOf(t, dpkg), catalogOf(t, family, "", osPackage(typ)))
		if !got.PackageDBReadable || got.Family != family || got.Release != "1.2" {
			t.Errorf("%s with %s packages: %+v", family, typ, got)
		}
	}
}

func skipped(t *testing.T, cat catalog, layers ...layer) []string {
	t.Helper()
	var paths []string
	for _, item := range skippedFiles(indexOf(t, layers...), cat) {
		if item.Reason == "" {
			t.Errorf("%s has no reason", item.Path)
		}
		paths = append(paths, item.Path)
	}
	slices.Sort(paths)
	return paths
}

var candidates = []string{
	"usr/gems/specifications/a-1.gemspec", "usr/gems/specifications/default/b-1.gemspec",
	"site/a-1.dist-info/METADATA", "site/b-1.egg-info/PKG-INFO", "site/c-1.egg-info", "site/d-1.egg",
	"var/lib/pacman/local/bash-5-1/desc",
	"app/a.jar", "app/a.war", "app/a.ear", "app/a.par", "app/a.sar", "app/a.nar", "app/a.jpi", "app/a.hpi",
	"app/a.kar", "app/a.lpkg", "app/a.rar", "app/a.far", "app/B.JAR", "app/c.War",
}

// @spec SCAN-IDX-006, RESULT-INPUT-010
func TestFilesSyftSaidNothingAboutAreUnread(t *testing.T) {
	files := layer{}
	var want []string
	for _, path := range candidates {
		files[path] = "x"
		want = append(want, "/"+path)
	}
	slices.Sort(want)
	if got := skipped(t, catalogOf(t, "", ""), files); !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// @spec SCAN-IDX-006
func TestOtherFilesAreNotExpectedToYieldPackages(t *testing.T) {
	files := layer{
		"app/package-lock.json": "x", "app/a.zip": "x", "app/a.aar": "x", "app/a.tar.gz": "x", "app/a.jar.txt": "x",
		"app/specifications.gemspec": "x", "app/a.gemspec": "x", "app/METADATA": "x", "app/PKG-INFO": "x",
		"app/desc": "x", "var/lib/pacman/local/desc": "x", "app/dir.jar/readme": "x", "app/d.egg/readme": "x",
		// A link is not another file.
		"app/link.jar": "-> readme",
	}
	if got := skipped(t, catalogOf(t, "", ""), files); len(got) != 0 {
		t.Errorf("got %q", got)
	}
	// A file removed by a later layer is not in the image.
	if got := skipped(t, catalogOf(t, "", ""), layer{"app/a.jar": "x"}, layer{"app/.wh.a.jar": ""}); len(got) != 0 {
		t.Errorf("got %q", got)
	}
}

// @spec SCAN-IDX-006
func TestFilesSyftAccountedFor(t *testing.T) {
	at := func(path, access string) artifact {
		return artifact{typ: "npm", name: access, version: "1",
			locations: `[` + location(path, access, diff0, "primary") + `]`}
	}
	cat := catalogOf(t, "",
		`[{"location": {"path": "/app/broken.jar"}, "unknowns": ["archive-cataloger: unable to extract archive"]}]`,
		at("/app/found.jar", "/app/found.jar"),
		at("/app/outer.war", "/app/outer.war!/WEB-INF/lib/x.jar"),
		at("/site/r.egg", "/site/r.egg!/EGG-INFO/PKG-INFO"),
		// Reached through a link: the path is the file, the access path the link.
		at("/opt/real.jar", "/app/linked.jar"),
		// A supporting location counts too.
		artifact{typ: "npm", name: "s", version: "1", locations: `[` +
			location("/app/primary", "/app/primary", diff0, "primary") + `,` +
			location("/app/support.jar", "/app/support.jar", diff0, "supporting") + `]`},
	)
	files := layer{
		"app/broken.jar": "x", "app/found.jar": "x", "app/outer.war": "x", "site/r.egg": "x",
		"opt/real.jar": "x", "app/support.jar": "x", "app/silent.jar": "x",
	}
	if got := skipped(t, cat, files); !slices.Equal(got, []string{"/app/silent.jar"}) {
		t.Errorf("got %q", got)
	}
}
