package registry

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/tgrecojr/whalewatch/internal/api"
)

// fetchManifest gets the manifest ref names (a tag or a digest), retrying what
// may pass. A manifest fetched by digest must have that digest.
//
// @spec REG-RES-003, REG-RES-017, REG-RES-023, REG-PULL-001, REG-SEC-006
func (c *Client) fetchManifest(ctx context.Context, e *entry, repo, ref string) (*manifest, []byte, *failure) {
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
		if strings.HasPrefix(ref, "sha256:") && digestOf(b) != ref {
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
// @spec REG-RES-024, REG-RES-025, REG-CFG-003
func (c *Client) Resolve(ctx context.Context, ref api.Reference, want string) (api.Resolved, error) {
	e := c.cfg.entries[ref.Registry]
	if e == nil {
		return api.Resolved{}, fmt.Errorf("%s is not a configured registry", ref.Registry)
	}
	res, err := c.resolve(ctx, e, ref, want)
	if err == nil {
		return res, nil
	}
	var f *failure
	if !errors.As(err, &f) {
		return api.Resolved{}, err
	}
	c.logFailure(e.host, f)
	switch f.class {
	case classNotFound:
		return api.Resolved{}, api.ErrImageNotFound
	case classFormat, classLimit:
		return api.Resolved{}, &api.ImageError{Limit: f.image.limit, Reason: f.image.reason}
	}
	return api.Resolved{}, f
}

func (c *Client) resolve(ctx context.Context, e *entry, ref api.Reference, want string) (api.Resolved, error) {
	ask := ref.Tag
	if ref.Digest != "" {
		ask = ref.Digest
	}
	repo := ref.Repository
	m, body, f := c.fetchManifest(ctx, e, repo, ask)
	if f != nil {
		return api.Resolved{}, f
	}
	var wanted *platform
	if want != "" {
		p, ok := parsePlatform(want)
		if !ok {
			return api.Resolved{}, &api.PlatformError{}
		}
		wanted = &p
	}
	var picked *platform
	if m.index {
		var entry *descriptor
		var available []string
		seen := map[string]bool{}
		var firsts = map[string]*descriptor{}
		for i := range m.doc.Manifests {
			d := &m.doc.Manifests[i]
			if d.Platform == nil || strings.EqualFold(d.Platform.OS, "unknown") || d.Annotations["vnd.docker.reference.type"] != "" {
				continue
			}
			p := normalize(d.Platform.OS, d.Platform.Arch, d.Platform.Variant)
			if !seen[p.String()] {
				seen[p.String()] = true
				available = append(available, p.String())
				firsts[p.String()] = d
			}
		}
		switch {
		case wanted != nil:
			entry = firsts[wanted.String()]
			if entry == nil {
				return api.Resolved{}, &api.PlatformError{Available: available}
			}
		case len(available) == 0:
			return api.Resolved{}, unsupported("the index holds no image")
		case len(available) > 1:
			return api.Resolved{}, &api.PlatformError{Required: true, Available: available}
		default:
			entry = firsts[available[0]]
		}
		if entry.MediaType != ociManifest && entry.MediaType != dockerManifest {
			return api.Resolved{}, unsupported("an index entry is not an image manifest")
		}
		p, _ := parsePlatform(entry.Platform.OS + "/" + entry.Platform.Arch + "/" + entry.Platform.Variant)
		picked = &p
		m, body, f = c.fetchManifest(ctx, e, repo, entry.Digest)
		if f != nil {
			return api.Resolved{}, f
		}
		if m.index {
			return api.Resolved{}, unsupported("an index entry is itself an index")
		}
	}
	if f := checkImage(m, c.limits); f != nil {
		return api.Resolved{}, f
	}
	_, have, f := c.fetchConfig(ctx, e, repo, m, nil)
	if f != nil {
		return api.Resolved{}, f
	}
	if wanted != nil && *wanted != have || picked != nil && *picked != have {
		return api.Resolved{}, &api.PlatformError{Available: []string{have.String()}}
	}
	return api.Resolved{Digest: digestOf(body), Platform: have.String()}, nil
}
