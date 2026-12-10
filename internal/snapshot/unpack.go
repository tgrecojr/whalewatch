package snapshot

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// errUnsafe is an archive that is not what the manifest says it is, or that would
// write what it should not.
var errUnsafe = errors.New("the archive is unsafe")

// storeError is a failure of the store, as opposed to a fault in what it served.
type storeError struct{ err error }

func (e *storeError) Error() string { return e.err.Error() }
func (e *storeError) Unwrap() error { return e.err }

// hashingReader hashes what passes through and marks failures of the underlying
// reader as the store's.
type hashingReader struct {
	r io.Reader
	h hash.Hash
}

func (h *hashingReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	h.h.Write(p[:n])
	if err != nil && err != io.EOF {
		err = &storeError{err}
	}
	return n, err
}

// unpack streams an archive through its digest and a zstd decoder into a tar
// reader and writes the regular files the database lists into dir, and only those.
// It returns the archive's digest, read to the end.
//
// @spec DIST-SYNC-010, DIST-SYNC-011
func unpack(body io.Reader, d Database, dir string) (string, error) {
	hr := &hashingReader{r: body, h: sha256.New()}
	err := unpackStream(hr, d, dir)
	// The digest is of the whole object, whatever the tar stream needed of it; and
	// a damaged archive looks like an unsafe one, so the digest says which it is.
	if _, drain := io.Copy(io.Discard, hr); drain != nil {
		var se *storeError
		if errors.As(drain, &se) {
			return "", drain
		}
	}
	return hex.EncodeToString(hr.h.Sum(nil)), err
}

// cleanRelative says whether an entry's name is a relative path with no component
// that is "..", ".", or empty.
func cleanRelative(name string) bool {
	if name == "" || path.IsAbs(name) || strings.Contains(name, "\\") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// onlyZeros reads r to its end and says whether every byte of it was zero.
func onlyZeros(r io.Reader) (bool, error) {
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		for _, b := range buf[:n] {
			if b != 0 {
				return false, nil
			}
		}
		if errors.Is(err, io.EOF) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
	}
}

func unpackStream(r io.Reader, d Database, dir string) error {
	// @spec DIST-SNAP-012
	zr, err := zstd.NewReader(r, zstd.WithDecoderMaxWindow(MaxWindow))
	if err != nil {
		return err
	}
	defer zr.Close()
	err = unpackTar(zr, d, dir)
	if errors.Is(err, zstd.ErrWindowSizeExceeded) || errors.Is(err, zstd.ErrDecoderSizeExceeded) {
		var se *storeError
		if !errors.As(err, &se) {
			return fmt.Errorf("%w: the archive's window is larger than a node allocates", errUnsafe)
		}
	}
	return err
}

func unpackTar(zr io.Reader, d Database, dir string) error {
	listed := map[string]File{}
	for _, f := range d.Files {
		listed[f.Path] = f
	}
	seen := map[string]bool{}
	var total int64
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			zeros, err := onlyZeros(zr)
			if err != nil {
				return err
			}
			if !zeros {
				return fmt.Errorf("%w: data follows the end of the archive", errUnsafe)
			}
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			return fmt.Errorf("%w: %q is not a regular file", errUnsafe, h.Name)
		}
		name := h.Name
		if !cleanRelative(name) {
			return fmt.Errorf("%w: %q is not a clean relative path", errUnsafe, name)
		}
		file, ok := listed[name]
		if !ok || seen[name] || h.Size > file.Size {
			return fmt.Errorf("%w: %q is not a file the manifest names, or is not what it names", errUnsafe, name)
		}
		seen[name] = true
		if total += h.Size; total > d.UnpackedSize {
			return fmt.Errorf("%w: the archive unpacks past its declared size", errUnsafe)
		}
		if err := writeFile(filepath.Join(dir, filepath.FromSlash(name)), tr, h.Size); err != nil {
			return err
		}
	}
}

// writeFile writes size bytes from r to a new file, and no more.
func writeFile(target string, r io.Reader, size int64) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, size))
	if err == nil && n != size {
		err = fmt.Errorf("%w: a file is shorter than its header says", errUnsafe)
	}
	return errors.Join(err, f.Close())
}
