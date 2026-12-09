package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
)

const (
	ociManifest    = "application/vnd.oci.image.manifest.v1+json"
	ociIndex       = "application/vnd.oci.image.index.v1+json"
	ociConfig      = "application/vnd.oci.image.config.v1+json"
	dockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	dockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	dockerConfig   = "application/vnd.docker.container.image.v1+json"
)

var acceptedManifests = []string{ociManifest, ociIndex, dockerManifest, dockerList}

// layerKinds are the layer media types that can be scanned, and how each is
// compressed.
var layerKinds = map[string]string{
	"application/vnd.oci.image.layer.v1.tar":            "tar",
	"application/vnd.oci.image.layer.v1.tar+gzip":       "gzip",
	"application/vnd.oci.image.layer.v1.tar+zstd":       "zstd",
	"application/vnd.docker.image.rootfs.diff.tar":      "tar",
	"application/vnd.docker.image.rootfs.diff.tar.gzip": "gzip",
	"application/vnd.docker.image.rootfs.diff.tar.zstd": "zstd",
}

func digestOf(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

// hexOf is the hex part of a sha256 digest, or false when it is not one.
func hexOf(digest string) (string, bool) {
	h, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(h) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(h); err != nil || strings.ToLower(h) != h {
		return "", false
	}
	return h, true
}

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        json.Number       `json:"size"`
	Data        json.RawMessage   `json:"data"`
	URLs        []string          `json:"urls"`
	Platform    *platformDoc      `json:"platform"`
	Annotations map[string]string `json:"annotations"`
}

type platformDoc struct {
	OS         string   `json:"os"`
	Arch       string   `json:"architecture"`
	Variant    string   `json:"variant"`
	OSVersion  string   `json:"os.version"`
	OSFeatures []string `json:"os.features"`
}

type manifestDoc struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        *descriptor  `json:"config"`
	Layers        []descriptor `json:"layers"`
	Manifests     []descriptor `json:"manifests"`
}

type configDoc struct {
	OS         string   `json:"os"`
	Arch       string   `json:"architecture"`
	Variant    string   `json:"variant"`
	OSVersion  string   `json:"os.version"`
	OSFeatures []string `json:"os.features"`
	Features   []string `json:"features"`
}

// manifest is a parsed manifest or index, and the media type it was read as.
type manifest struct {
	doc   manifestDoc
	kind  string
	index bool
}

// parseManifest reads a manifest's type from its content, using the Content-Type
// only when the content states none.
//
// @spec REG-RES-015, REG-RES-016
func parseManifest(host string, body []byte, contentType string) (*manifest, *failure) {
	var doc manifestDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, content(host, "a manifest that is not JSON")
	}
	header, _, _ := strings.Cut(contentType, ";")
	header = strings.TrimSpace(header)
	kind := doc.MediaType
	if kind == "" {
		kind = header
	} else if isManifestType(header) && header != kind {
		return nil, unsupported("the manifest's type disagrees with its Content-Type")
	}
	switch kind {
	case ociManifest, dockerManifest:
		if doc.SchemaVersion != 2 {
			return nil, unsupported("the manifest is not schema version 2")
		}
		return &manifest{doc: doc, kind: kind}, nil
	case ociIndex, dockerList:
		return &manifest{doc: doc, kind: kind, index: true}, nil
	}
	return nil, unsupported("the manifest is not an OCI or Docker image manifest or index")
}

func isManifestType(t string) bool {
	switch t {
	case ociManifest, ociIndex, dockerManifest, dockerList:
		return true
	}
	return false
}

// size reads a descriptor's size: a whole number from 0 up.
func (d descriptor) size() (int64, bool) {
	n, err := strconv.ParseInt(string(d.Size), 10, 64)
	return n, err == nil && n >= 0
}

// checkImage decides from an image manifest alone whether it can be scanned, and
// whether it is within the limits.
//
// @spec REG-RES-016, REG-RES-017, REG-RES-018, REG-RES-019, REG-RES-020, REG-PULL-014
func checkImage(m *manifest, l Limits) *failure {
	if m.doc.Config == nil {
		return unsupported("the manifest has no configuration")
	}
	switch m.doc.Config.MediaType {
	case ociConfig, dockerConfig:
	default:
		return unsupported("the configuration is not an image configuration")
	}
	all := append([]descriptor{*m.doc.Config}, m.doc.Layers...)
	var sum int64
	for _, d := range all {
		if len(d.Data) > 0 && string(d.Data) != "null" {
			return unsupported("a descriptor carries its content inline")
		}
		if len(d.URLs) > 0 {
			return unsupported("a layer is fetched from outside the registry")
		}
		if _, ok := hexOf(d.Digest); !ok {
			return unsupported("a descriptor has a digest that is not sha256")
		}
		n, ok := d.size()
		if !ok {
			return unsupported("a descriptor has a size that is not a whole number")
		}
		if n > math.MaxInt64-sum {
			return unsupported("the sizes cannot be added")
		}
		sum += n
	}
	if n, _ := m.doc.Config.size(); n > maxConfigBytes {
		return unsupported("the configuration is larger than 1 MiB")
	}
	seen := map[string]bool{}
	var image int64
	for _, d := range m.doc.Layers {
		if _, ok := layerKinds[d.MediaType]; !ok {
			return unsupported("a layer is not a tar archive of a kind that can be scanned")
		}
		n, _ := d.size()
		if n > l.MaxLayerBytes {
			return overLimit("layer_bytes", "a layer is larger than the limit")
		}
		if !seen[d.Digest] {
			seen[d.Digest] = true
			image += n
		}
	}
	if len(seen) > l.MaxLayers {
		return overLimit("layers", "the image has more layers than the limit")
	}
	if image > l.MaxImageBytes {
		return overLimit("image_bytes", "the layers are larger together than the limit")
	}
	return nil
}

// platform is os/arch[/variant], in lower case and without a default variant.
type platform struct{ os, arch, variant string }

func (p platform) String() string {
	s := p.os + "/" + p.arch
	if p.variant != "" {
		s += "/" + p.variant
	}
	return s
}

func normalize(os, arch, variant string) platform {
	p := platform{strings.ToLower(os), strings.ToLower(arch), strings.ToLower(variant)}
	if (p.arch == "amd64" && p.variant == "v1") || (p.arch == "arm64" && p.variant == "v8") {
		p.variant = ""
	}
	return p
}

// maxPlatforms is how many platforms an index may have.
const maxPlatforms = 128

// platformName is what an operating system, architecture, or variant may be.
var platformName = regexp.MustCompile(`^[a-z0-9._-]{1,32}$`)

// named is the platform that os, arch, and variant state, or false when one of
// them is not a name. The variant may be absent.
//
// @spec REG-RES-027
func named(os, arch, variant string) (platform, bool) {
	p := normalize(os, arch, variant)
	if !platformName.MatchString(p.os) || !platformName.MatchString(p.arch) {
		return platform{}, false
	}
	if variant != "" && !platformName.MatchString(strings.ToLower(variant)) {
		return platform{}, false
	}
	return p, true
}

// parsePlatform reads os/arch[/variant], each part a name.
//
// @spec REG-RES-028
func parsePlatform(s string) (platform, bool) {
	parts := strings.Split(s, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return platform{}, false
	}
	if len(parts) == 3 {
		if parts[2] == "" {
			return platform{}, false
		}
		return named(parts[0], parts[1], parts[2])
	}
	return named(parts[0], parts[1], "")
}

// agree compares the platform an index entry stated with the one the image's
// configuration states. They must name the same operating system and
// architecture; a variant that only one states is the image's, and when both
// state one they must be the same.
//
// @spec REG-RES-029
func agree(entry, config platform) (platform, bool) {
	if entry.os != config.os || entry.arch != config.arch {
		return platform{}, false
	}
	switch {
	case config.variant == "":
		return entry, true
	case entry.variant == "" || entry.variant == config.variant:
		return config, true
	}
	return platform{}, false
}

// platformOf reads the platform an image's configuration states.
//
// @spec REG-RES-011, REG-RES-012, REG-RES-027
func platformOf(body []byte) (platform, *failure) {
	var cfg configDoc
	if err := json.Unmarshal(body, &cfg); err != nil || cfg.OS == "" || cfg.Arch == "" {
		return platform{}, unsupported("the configuration states no platform")
	}
	if cfg.OSVersion != "" || len(cfg.OSFeatures) > 0 || len(cfg.Features) > 0 {
		return platform{}, unsupported("the image states an operating system version or features")
	}
	p, ok := named(cfg.OS, cfg.Arch, cfg.Variant)
	if !ok {
		return platform{}, unsupported("the configuration states a platform that is not made of names")
	}
	return p, nil
}
