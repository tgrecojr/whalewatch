package snapshot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
)

var (
	errDiskFull = errors.New("the disk has no room for the snapshot")
	errChecksum = errors.New("a digest does not match the manifest")
	errStalled  = errors.New("the download went too long without a byte")
)

// outcome is why a snapshot was not installed.
type outcome struct {
	rejection logging.ReasonCode
	database  string
	err       error
}

// install builds a snapshot, verifies it, and makes it current.
func (s *Syncer) install(ctx context.Context, id string, m Manifest, manifestRaw, signature []byte) *outcome {
	began := time.Now()
	dir := s.cfg.Dir
	final := filepath.Join(dir, id)
	if _, err := os.Stat(filepath.Join(final, pin.VerifiedName)); err == nil {
		// Built and verified before, and not made current: use the node's own files.
		err := s.activateLocal(ctx, id)
		var damaged *damagedError
		switch {
		case err == nil:
			return nil
		case !errors.As(err, &damaged):
			return &outcome{err: err}
		}
		// It was damaged and is out of use: build it again.
	}
	if _, err := os.Lstat(final); err == nil {
		// What is there was never verified, or no longer is, and a scan can hold
		// only what was current: nothing is built until it is gone.
		if removed, err := pin.Remove(dir, id); err != nil || !removed {
			return &outcome{err: errors.Join(errors.New("an unverified snapshot of this ID is still held"), err)}
		}
	}
	sources := s.linkSources(m)
	if err := s.checkRoom(m, sources); err != nil {
		return &outcome{err: err}
	}
	build := filepath.Join(dir, pin.IncomingDir, id)
	defer func() { clearDir(filepath.Join(dir, pin.IncomingDir)) }()
	if err := os.MkdirAll(build, 0o755); err != nil {
		return &outcome{err: err}
	}
	for _, d := range m.Databases {
		if source, ok := sources[d.Name]; ok {
			if err := s.linkOrCopy(source, build, d); err != nil {
				return &outcome{err: err}
			}
			continue
		}
		if err := s.download(ctx, build, d); err != nil {
			return failure(d.Name, err)
		}
	}
	for name, data := range map[string][]byte{pin.ManifestName: manifestRaw, pin.ManifestName + ".sig": signature, pin.LockName: nil} {
		if err := os.WriteFile(filepath.Join(build, name), data, 0o644); err != nil {
			return &outcome{err: err}
		}
	}
	if err := s.cfg.Platform.fault("verify"); err != nil {
		return &outcome{err: err}
	}
	if err := verifyBuilt(ctx, build, m, s.progress); err != nil {
		refused := failure("", err)
		if _, linked := sources[refused.database]; linked && refused.rejection != "" {
			// The files it was linked from are damaged on this node.
			//
			// @spec DIST-SYNC-032
			for _, d := range m.Databases {
				if d.Name == refused.database {
					s.distrust[d.SHA256] = true
				}
			}
		}
		return refused
	}
	if err := makeReadOnly(build); err != nil {
		return &outcome{err: err}
	}
	if err := os.WriteFile(filepath.Join(build, pin.VerifiedName), nil, 0o444); err != nil {
		return &outcome{err: err}
	}
	if err := s.cfg.Platform.fault("flush"); err != nil {
		return &outcome{err: err}
	}
	if err := flush(build); err != nil {
		return &outcome{err: err}
	}
	if err := s.cfg.Platform.fault("move"); err != nil {
		return &outcome{err: err}
	}
	if err := os.Rename(build, final); err != nil {
		return &outcome{err: err}
	}
	if err := syncDir(dir); err != nil {
		return &outcome{err: err}
	}
	if err := s.activate(id, m.Sequence, began); err != nil {
		return &outcome{err: err}
	}
	return nil
}

// failure turns an error of building a snapshot into the rejection it is, or a
// failure of the sync.
func failure(database string, err error) *outcome {
	var refused *VerifyError
	var named *namedError
	if errors.As(err, &named) {
		database = named.database
	}
	switch {
	case errors.As(err, &refused):
		return &outcome{rejection: refused.Reason, database: database}
	case errors.Is(err, errUnsafe):
		return &outcome{rejection: logging.ReasonArchiveUnsafe, database: database}
	case errors.Is(err, errChecksum):
		return &outcome{rejection: logging.ReasonChecksumMismatch, database: database}
	}
	return &outcome{err: err}
}

// linkSources finds, for each database of the manifest, a verified snapshot on the
// node that holds the same archive, leaving out the archives whose files on this
// node have failed a verification.
func (s *Syncer) linkSources(m Manifest) map[string]string {
	sources := map[string]string{}
	entries, _ := os.ReadDir(s.cfg.Dir) //nolint:errcheck // a missing directory has no sources
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		root := filepath.Join(s.cfg.Dir, e.Name())
		if _, err := os.Stat(filepath.Join(root, pin.VerifiedName)); err != nil {
			continue
		}
		held, err := s.localManifest(e.Name())
		if err != nil {
			continue
		}
		for _, have := range held.Databases {
			for _, want := range m.Databases {
				if have.Name == want.Name && have.SHA256 == want.SHA256 && !s.distrust[want.SHA256] {
					sources[want.Name] = root
				}
			}
		}
	}
	return sources
}

// checkRoom requires room for the databases that are not linked, and a margin.
//
// @spec DIST-SYNC-008
func (s *Syncer) checkRoom(m Manifest, sources map[string]string) error {
	var need int64
	for _, d := range m.Databases {
		if _, linked := sources[d.Name]; !linked {
			need += d.UnpackedSize
		}
	}
	free, err := s.cfg.Platform.freeBytes(s.cfg.Dir)
	if err != nil {
		return err
	}
	if free < need+s.cfg.DiskMargin {
		return errDiskFull
	}
	return nil
}

// linkOrCopy takes a database's files from a snapshot the node holds: linked, or
// copied when they cannot be.
//
// @spec DIST-SYNC-009, DIST-SYNC-021
func (s *Syncer) linkOrCopy(source, build string, d Database) error {
	for _, f := range d.Files {
		from, to := filepath.Join(source, filepath.FromSlash(f.Path)), filepath.Join(build, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			return err
		}
		if err := s.cfg.Platform.link(from, to); err == nil {
			continue
		}
		if err := s.cfg.Platform.fault("copy:" + d.Name); err != nil {
			return err
		}
		if err := copyFile(from, to); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}

// stallGuard ends a download that has gone too long without a byte: it cancels
// the request and closes the body, whichever the store heeds.
type stallGuard struct {
	mu      sync.Mutex
	timer   *time.Timer
	limit   time.Duration
	body    io.Closer
	stalled bool
	moved   func()
}

func newStallGuard(limit time.Duration, cancel context.CancelFunc, moved func()) *stallGuard {
	g := &stallGuard{limit: limit, moved: moved}
	g.timer = time.AfterFunc(limit, func() {
		g.mu.Lock()
		g.stalled = true
		body := g.body
		g.mu.Unlock()
		cancel()
		if body != nil {
			_ = body.Close()
		}
	})
	return g
}

func (g *stallGuard) watch(body io.ReadCloser) io.Reader {
	g.mu.Lock()
	g.body = body
	g.mu.Unlock()
	return readerFunc(func(p []byte) (int, error) {
		n, err := body.Read(p)
		if n > 0 {
			g.timer.Reset(g.limit)
			g.moved()
		}
		return n, err
	})
}

func (g *stallGuard) stop() bool {
	g.timer.Stop()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stalled
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// download fetches a database's archive and unpacks it into build.
//
// @spec DIST-SYNC-034
func (s *Syncer) download(ctx context.Context, build string, d Database) error {
	if err := s.cfg.Platform.fault("download:" + d.Name); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	guard := newStallGuard(s.cfg.StallLimit, cancel, s.progress)
	body, _, err := s.cfg.Store.Get(ctx, DatabaseKey(d.Name, d.SHA256))
	if err != nil {
		guard.stop()
		return &storeError{err}
	}
	defer func() { _ = body.Close() }()
	digest, err := unpack(guard.watch(body), d, build)
	if guard.stop() {
		return &storeError{errStalled}
	}
	var se *storeError
	if errors.As(err, &se) {
		return err
	}
	if digest != d.SHA256 {
		return errChecksum
	}
	return err
}

// verifyBuilt checks a snapshot directory against its manifest: every file, nothing
// else, and each database as the updater checked it. It calls moved as it reads.
//
// @spec DIST-SYNC-012
func verifyBuilt(ctx context.Context, root string, m Manifest, moved func()) error {
	allowed := map[string]bool{
		pin.ManifestName: true, pin.ManifestName + ".sig": true, pin.LockName: true, pin.VerifiedName: true,
		pin.RetiredName: true,
	}
	for _, d := range m.Databases {
		for _, f := range d.Files {
			allowed[f.Path] = true
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := checkFile(filepath.Join(root, filepath.FromSlash(f.Path)), f, moved); err != nil {
				return &namedError{database: d.Name, err: err}
			}
		}
	}
	err := filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if !allowed[filepath.ToSlash(rel)] {
			return fmt.Errorf("%w: %s is not in the manifest", errChecksum, rel)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, d := range m.Databases {
		info, err := VerifyDatabase(ctx, d.Name, root)
		if err != nil {
			return &namedError{database: d.Name, err: err}
		}
		if !info.Built.Equal(d.Built) || info.Schema != d.Schema {
			return &namedError{database: d.Name, err: &VerifyError{Reason: logging.ReasonDatabaseUnreadable, Err: errors.New("the database does not state what the manifest says")}}
		}
		moved()
	}
	return nil
}

// namedError says which database an error is about.
type namedError struct {
	database string
	err      error
}

func (e *namedError) Error() string { return e.database + ": " + e.err.Error() }
func (e *namedError) Unwrap() error { return e.err }

func checkFile(path string, f File, moved func()) error {
	in, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%w: %v", errChecksum, err)
	}
	defer func() { _ = in.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, readerFunc(func(p []byte) (int, error) {
		n, err := in.Read(p)
		if n > 0 {
			moved()
		}
		return n, err
	}))
	if err != nil || n != f.Size || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return fmt.Errorf("%w: %s", errChecksum, f.Path)
	}
	return nil
}

// makeReadOnly removes the write permission of every file.
func makeReadOnly(root string) error {
	return filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		return os.Chmod(p, 0o444)
	})
}

// flush writes a tree's files and directories to disk.
func flush(root string) error {
	return filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return syncPath(p)
	})
}

func syncPath(p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	err = f.Sync()
	return errors.Join(err, f.Close())
}

func syncDir(dir string) error { return syncPath(dir) }
