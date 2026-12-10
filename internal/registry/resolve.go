package registry

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/tgrecojr/whalewatch/internal/image"
)

// fetchManifest gets the manifest ref names, retrying what may pass. A ref that
// is a digest must be a sha256 digest, and the manifest must have it; no request
// is made with any other.
//
// @spec REG-RES-003, REG-RES-017, REG-RES-023, REG-RES-030, REG-PULL-001, REG-PULL-021, REG-SEC-006
func (c *Client) fetchManifest(ctx context.Context, e *entry, repo, ref string, byDigest bool) (*manifest, []byte, *failure) {
	if _, ok := hexOf(ref); byDigest && !ok {
		return nil, nil, notResolved(e.host, "a digest that is not sha256")
	}
	var m *manifest
	var body []byte
	f := c.try(ctx, func() *failure {
		resp, f := c.get(ctx, e, "/v2/"+repo+"/manifests/"+ref, repo, acceptedManifests)
		if f != nil {
			return f
		}
		defer func() { _ = resp.Body.Close() }()
		b, tooBig, err := readAll(resp.Body, maxManifestBytes)
		if tooBig {
			return unsupported("the manifest is larger than 4 MiB")
		}
		if err != nil {
			return unavailable(e.host, 0, ctx.Err() == nil, "the answer was cut off")
		}
		if byDigest && digestOf(b) != ref {
			return content(e.host, "a manifest that does not have its digest")
		}
		parsed, f := parseManifest(e.host, b, resp.Header.Get("Content-Type"))
		if f != nil {
			return f
		}
		m, body = parsed, b
		return nil
	})
	return m, body, f
}

// fetchConfig gets an image's configuration and returns its platform, checked
// by check.
func (c *Client) fetchConfig(ctx context.Context, e *entry, repo string, m *manifest, check func(platform) *failure) ([]byte, platform, *failure) {
	var cfg []byte
	var p platform
	f := c.try(ctx, func() *failure {
		resp, f := c.get(ctx, e, "/v2/"+repo+"/blobs/"+m.doc.Config.Digest, repo, nil)
		if f != nil {
			return f
		}
		defer func() { _ = resp.Body.Close() }()
		b, tooBig, err := readAll(resp.Body, maxConfigBytes)
		if tooBig {
			return content(e.host, "a configuration larger than declared")
		}
		if err != nil {
			return unavailable(e.host, 0, ctx.Err() == nil, "the answer was cut off")
		}
		if digestOf(b) != m.doc.Config.Digest {
			return content(e.host, "a configuration that does not have its digest")
		}
		if size, _ := m.doc.Config.size(); int64(len(b)) != size {
			return content(e.host, "a configuration that is not the size declared")
		}
		plat, f := platformOf(b)
		if f != nil {
			return f
		}
		if check != nil {
			if f := check(plat); f != nil {
				return f
			}
		}
		cfg, p = b, plat
		return nil
	})
	return cfg, p, f
}

// Resolve turns a reference into the one image to scan.
//
// @spec REG-RES-001, REG-RES-002, REG-RES-004, REG-RES-005, REG-RES-006, REG-RES-007, REG-RES-008,
// @spec REG-RES-009, REG-RES-010, REG-RES-012, REG-RES-013, REG-RES-014, REG-RES-021, REG-RES-022,
// @spec REG-RES-024, REG-RES-025, REG-RES-028, REG-CFG-003, REG-SEC-010
func (c *Client) Resolve(ctx context.Context, ref image.Reference, want string) (res image.Resolved, err error) {
	e := c.cfg.entries[ref.Registry]
	if e == nil {
		return image.Resolved{}, fmt.Errorf("%s is not a configured registry", ref.Registry)
	}
	var wanted *platform
	if want != "" {
		p, ok := parsePlatform(want)
		if !ok {
			return image.Resolved{}, &image.PlatformError{}
		}
		wanted = &p
	}
	defer func() {
		if recover() != nil {
			c.failedUnexpectedly(ctx)
			res, err = image.Resolved{}, errors.New(e.host+" is unavailable: resolving failed unexpectedly")
		}
	}()
	res, err = c.resolve(ctx, e, ref, wanted)
	if err == nil {
		return res, nil
	}
	var f *failure
	if !errors.As(err, &f) {
		return image.Resolved{}, err
	}
	c.logFailure(ctx, e.host, f)
	switch f.class {
	case classNotFound:
		return image.Resolved{}, image.ErrImageNotFound
	case classFormat, classLimit:
		return image.Resolved{}, &image.ImageError{Limit: f.image.limit, Reason: f.image.reason}
	}
	return image.Resolved{}, f
}

func (c *Client) resolve(ctx context.Context, e *entry, ref image.Reference, wanted *platform) (image.Resolved, error) {
	ask, byDigest := ref.Tag, false
	if ref.Digest != "" {
		ask, byDigest = ref.Digest, true
	}
	repo := ref.Repository
	m, body, f := c.fetchManifest(ctx, e, repo, ask, byDigest)
	if f != nil {
		return image.Resolved{}, f
	}
	var picked *platform
	if m.index {
		entry, entryPlatform, err := pick(m, wanted)
		if err != nil {
			return image.Resolved{}, err
		}
		picked = &entryPlatform
		m, body, f = c.fetchManifest(ctx, e, repo, entry.Digest, true)
		if f != nil {
			return image.Resolved{}, f
		}
		if m.index {
			return image.Resolved{}, unsupported("an index entry is itself an index")
		}
	}
	if f := checkImage(m, c.limits); f != nil {
		return image.Resolved{}, f
	}
	_, have, f := c.fetchConfig(ctx, e, repo, m, nil)
	if f != nil {
		return image.Resolved{}, f
	}
	switch {
	case picked != nil:
		agreed, ok := agree(*picked, have)
		if !ok {
			return image.Resolved{}, &image.PlatformError{Available: []string{have.String()}}
		}
		have = agreed
	case wanted != nil && *wanted != have:
		return image.Resolved{}, &image.PlatformError{Available: []string{have.String()}}
	}
	return image.Resolved{Digest: digestOf(body), Platform: have.String()}, nil
}

// pick chooses the entry of an index to scan: the one of the platform wanted,
// or the only one when none was. It returns the entry and the platform the
// entry states. Entries that are not images are not platforms of the image.
//
// @spec REG-RES-004, REG-RES-006, REG-RES-007, REG-RES-008, REG-RES-026, REG-RES-027
func pick(m *manifest, wanted *platform) (*descriptor, platform, error) {
	var available []string
	firsts := map[string]*descriptor{}
	platforms := map[string]platform{}
	for i := range m.doc.Manifests {
		d := &m.doc.Manifests[i]
		if d.Platform == nil || strings.EqualFold(d.Platform.OS, "unknown") || d.Annotations["vnd.docker.reference.type"] != "" {
			continue
		}
		p, ok := named(d.Platform.OS, d.Platform.Arch, d.Platform.Variant)
		if !ok {
			return nil, platform{}, unsupported("an index entry states a platform that is not made of names")
		}
		if firsts[p.String()] == nil {
			available = append(available, p.String())
			firsts[p.String()] = d
			platforms[p.String()] = p
		}
	}
	if len(available) > maxPlatforms {
		return nil, platform{}, unsupported("the index has more platforms than can be listed")
	}
	var chosen string
	switch {
	case wanted != nil:
		chosen = wanted.String()
		if firsts[chosen] == nil {
			return nil, platform{}, &image.PlatformError{Available: available}
		}
	case len(available) == 0:
		return nil, platform{}, unsupported("the index holds no image")
	case len(available) > 1:
		return nil, platform{}, &image.PlatformError{Required: true, Available: available}
	default:
		chosen = available[0]
	}
	entry := firsts[chosen]
	if entry.MediaType != ociManifest && entry.MediaType != dockerManifest {
		return nil, platform{}, unsupported("an index entry is not an image manifest")
	}
	if _, ok := hexOf(entry.Digest); !ok {
		return nil, platform{}, unsupported("an index entry has a digest that is not sha256")
	}
	return entry, platforms[chosen], nil
}
