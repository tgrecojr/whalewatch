package registry

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/worker"
)

// diskError marks an error of the worker's own disk.
type diskError struct{ error }

func local() *failure {
	return &failure{class: classLocal, err: errors.New("the scratch directory cannot be written")}
}

// Pull writes the image of target into dir as an OCI layout.
//
// @spec REG-PULL-001, REG-PULL-002, REG-PULL-003, REG-PULL-004, REG-PULL-008, REG-PULL-009,
// @spec REG-PULL-010, REG-PULL-016, REG-PULL-017, REG-PULL-018
func (c *Client) Pull(ctx context.Context, target jobs.Target, dir string) error {
	e := c.cfg.entries[target.Registry]
	if e == nil {
		return &worker.PullError{Kind: worker.PullRefused, Code: "REGISTRY_REFUSED", Err: errors.New(target.Registry + " is not a configured registry")}
	}
	f := c.pull(ctx, e, target, dir)
	if f == nil {
		return nil
	}
	clean(dir)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	c.logFailure(e.host, f)
	return pullError(f)
}

func pullError(f *failure) *worker.PullError {
	pe := &worker.PullError{Err: f}
	switch f.class {
	case classNotFound:
		pe.Kind, pe.Code = worker.PullNotFound, "IMAGE_NOT_FOUND"
	case classLimit:
		pe.Kind, pe.Code = worker.PullLimitExceeded, "IMAGE_LIMIT_EXCEEDED"
	case classFormat:
		pe.Kind, pe.Code = worker.PullFormatUnsupported, "IMAGE_FORMAT_UNSUPPORTED"
	case classContent:
		pe.Kind, pe.Code = worker.PullFailed, "REGISTRY_CONTENT_INVALID"
	case classLocal:
		pe.Kind, pe.Code = worker.PullLocalFailure, "INTERNAL_ERROR"
	default: // unavailable, or the service's credentials refused
		pe.Kind, pe.Code = worker.PullFailed, "REGISTRY_UNAVAILABLE"
	}
	return pe
}

// clean removes what a failed pull wrote.
func clean(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

func (c *Client) pull(ctx context.Context, e *entry, t jobs.Target, dir string) *failure {
	repo := t.Repository
	m, manifestBody, f := c.fetchManifest(ctx, e, repo, t.Digest)
	if f != nil {
		return f
	}
	if m.index {
		return unsupported("the digest names an index, not an image")
	}
	if f := checkImage(m, c.limits); f != nil {
		return f
	}
	want, _ := parsePlatform(t.Platform)
	configBody, have, f := c.fetchConfig(ctx, e, repo, m, func(p platform) *failure {
		if p != want {
			return content(e.host, "an image of another platform")
		}
		return nil
	})
	if f != nil {
		return f
	}

	blobs := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0o755); err != nil {
		return local()
	}
	if err := writeBlob(blobs, m.doc.Config.Digest, configBody); err != nil {
		return local()
	}

	var layers []descriptor
	seen := map[string]bool{}
	for _, d := range m.doc.Layers {
		if !seen[d.Digest] {
			seen[d.Digest] = true
			layers = append(layers, d)
		}
	}
	if f := c.fetchLayers(ctx, e, repo, layers, blobs); f != nil {
		return f
	}

	if err := writeBlob(blobs, t.Digest, manifestBody); err != nil {
		return local()
	}
	if err := writeFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`)); err != nil {
		return local()
	}
	plat := map[string]string{"os": have.os, "architecture": have.arch}
	if have.variant != "" {
		plat["variant"] = have.variant
	}
	index, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests": []any{map[string]any{
			"mediaType": manifestType(m), "digest": t.Digest, "size": len(manifestBody), "platform": plat,
		}},
	})
	if err := writeFile(filepath.Join(dir, "index.json"), index); err != nil {
		return local()
	}
	return nil
}

func manifestType(m *manifest) string {
	if m.doc.MediaType != "" {
		return m.doc.MediaType
	}
	return dockerManifest
}

// writeFile writes b to name and flushes it to disk.
func writeFile(name string, b []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// writeBlob puts content in blobs under its digest.
func writeBlob(blobs, digest string, b []byte) error {
	h, _ := hexOf(digest)
	tmp, err := os.CreateTemp(blobs, ".tmp-")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(blobs, h))
}

// fetchLayers fetches the layers several at a time, stopping at the first failure.
//
// @spec REG-PULL-004, REG-PULL-015
func (c *Client) fetchLayers(ctx context.Context, e *entry, repo string, layers []descriptor, blobs string) *failure {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		first *failure
		slots = make(chan struct{}, c.limits.Concurrency)
	)
	for _, d := range layers {
		slots <- struct{}{}
		mu.Lock()
		stop := first != nil
		mu.Unlock()
		if stop {
			<-slots
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			f := func() (f *failure) {
				// A panic is a local failure, so that a pull never succeeds without a layer.
				defer func() {
					if recover() != nil {
						c.log.InternalError(logging.InternalErrorEvent{ErrorCode: logging.ErrorPanic})
						f = &failure{class: classLocal, err: errors.New("fetching a layer failed")}
					}
				}()
				return c.fetchLayer(ctx, e, repo, d, blobs)
			}()
			if f != nil {
				mu.Lock()
				if first == nil {
					first = f
					cancel()
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return first
}

// fetchLayer gets one layer, retrying what may pass, and requesting a download
// link again once when it expired.
//
// @spec REG-PULL-011, REG-PULL-012
func (c *Client) fetchLayer(ctx context.Context, e *entry, repo string, d descriptor, blobs string) *failure {
	refetched := false
	return c.try(ctx, func() *failure {
		f := c.layerOnce(ctx, e, repo, d, blobs)
		if expiredLink(f) && !refetched {
			refetched = true
			f = c.layerOnce(ctx, e, repo, d, blobs)
		}
		return f
	})
}

// layerOnce makes one request for a layer and writes it when it is what it says.
//
// @spec REG-PULL-005, REG-PULL-006, REG-PULL-007, REG-PULL-013
func (c *Client) layerOnce(ctx context.Context, e *entry, repo string, d descriptor, blobs string) *failure {
	size, _ := d.size()
	resp, f := c.get(ctx, e, "/v2/"+repo+"/blobs/"+d.Digest, repo, nil)
	if f != nil {
		return f
	}
	defer func() { _ = resp.Body.Close() }()
	tmp, err := os.CreateTemp(blobs, ".tmp-")
	if err != nil {
		return local()
	}
	keep := false
	defer func() {
		_ = tmp.Close()
		if !keep {
			_ = os.Remove(tmp.Name())
		}
	}()

	body := io.LimitReader(resp.Body, size+1)
	head := make([]byte, 512)
	n, err := io.ReadFull(body, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return unavailable(e.host, 0, ctx.Err() == nil, "the answer was cut off")
	}
	head = head[:n]
	if !looksLike(layerKinds[d.MediaType], head) {
		return unsupported("a layer is not what its media type says")
	}
	hash := sha256.New()
	out := io.MultiWriter(diskWriter{tmp}, hash)
	if _, err := out.Write(head); err != nil {
		return local()
	}
	written := int64(n)
	rest, err := io.Copy(out, body)
	written += rest
	if err != nil {
		var de diskError
		if errors.As(err, &de) {
			return local()
		}
		return unavailable(e.host, 0, ctx.Err() == nil, "the answer was cut off")
	}
	switch {
	case written > size:
		return content(e.host, "a blob larger than declared")
	case written < size:
		return content(e.host, "a blob shorter than declared")
	case "sha256:"+hex.EncodeToString(hash.Sum(nil)) != d.Digest:
		return content(e.host, "a blob that does not have its digest")
	}
	if err := tmp.Sync(); err != nil {
		return local()
	}
	if err := tmp.Close(); err != nil {
		return local()
	}
	h, _ := hexOf(d.Digest)
	if err := os.Rename(tmp.Name(), filepath.Join(blobs, h)); err != nil {
		return local()
	}
	keep = true
	return nil
}

type diskWriter struct{ f *os.File }

func (w diskWriter) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	if err != nil {
		return n, diskError{err}
	}
	return n, nil
}

// looksLike checks the first bytes of a layer against how its media type says it
// is compressed.
func looksLike(kind string, head []byte) bool {
	switch kind {
	case "gzip":
		return bytes.HasPrefix(head, []byte{0x1f, 0x8b})
	case "zstd":
		return bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd})
	case "tar":
		if len(head) == 0 {
			return true
		}
		_, err := tar.NewReader(bytes.NewReader(head)).Next()
		return err == nil || errors.Is(err, io.EOF)
	}
	return false
}
