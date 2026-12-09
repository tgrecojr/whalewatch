package snapshot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
)

// ErrRefused is why a node sync will not start.
var ErrRefused = errors.New("the node sync refuses to start")

const (
	floorFile       = ".floor"
	futureTolerance = 5 * time.Minute
	maxBackoff      = 10 * time.Minute
	maxSmallObject  = 4 << 20
)

// SyncConfig is what a node sync needs.
type SyncConfig struct {
	Store      Reader
	Dir        string
	Keys       func() (PublicKeys, error)
	Node       string
	Interval   time.Duration
	HoldLimit  time.Duration
	MaxAge     time.Duration
	DiskMargin int64
	Now        func() time.Time
	Log        *logging.Logger
	Platform   Platform
}

// Syncer is a node sync.
type Syncer struct {
	cfg    SyncConfig
	ready  bool
	floor  int64
	failID string
	wait   time.Duration
	next   time.Time
}

// NewSyncer makes a node sync.
func NewSyncer(cfg SyncConfig) *Syncer {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Interval <= 0 {
		cfg.Interval = time.Minute
	}
	return &Syncer{cfg: cfg}
}

// refusal is a failure that is the operator's to fix, with the setting at fault.
func (s *Syncer) refuse(why error) error {
	s.cfg.Log.ServiceRefused([]string{"WHALEWATCH_SNAPSHOT_DIR"})
	return fmt.Errorf("%w: %w", ErrRefused, why)
}

// Start checks the node and repairs its state.
//
// @spec DIST-SYNC-018, DIST-SYNC-019, DIST-SYNC-020, DIST-SYNC-024
func (s *Syncer) Start(ctx context.Context) error {
	dir, p := s.cfg.Dir, s.cfg.Platform
	for _, sub := range []string{"", pin.IncomingDir, pin.DeletingDir} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			return s.refuse(err)
		}
	}
	if err := p.checkLocal(dir); err != nil {
		return s.refuse(err)
	}
	if same, err := p.sameFilesystem(dir, filepath.Join(dir, pin.IncomingDir)); err != nil || !same {
		return s.refuse(errors.New("snapshots and the incoming directory are on different filesystems"))
	}
	if err := p.checkLocks(filepath.Join(dir, ".locktest")); err != nil {
		return s.refuse(err)
	}
	if err := s.load(); err != nil {
		return err
	}
	if id, ok := s.current(); ok {
		if m, err := s.localManifest(id); err == nil && m.Sequence > s.floor {
			if err := s.setFloor(m.Sequence); err != nil {
				return err
			}
		}
	}
	keys, err := s.cfg.Keys()
	if err != nil {
		return err
	}
	s.repair(ctx, keys)
	s.revoke(keys)
	return nil
}

// load prepares the directory and reads the floor, once.
func (s *Syncer) load() error {
	if s.ready {
		return nil
	}
	for _, sub := range []string{"", pin.IncomingDir, pin.DeletingDir} {
		if err := os.MkdirAll(filepath.Join(s.cfg.Dir, sub), 0o755); err != nil {
			return err
		}
	}
	data, err := os.ReadFile(filepath.Join(s.cfg.Dir, floorFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	default:
		if s.floor, err = strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64); err != nil {
			return fmt.Errorf("the floor file is not a number: %w", err)
		}
	}
	s.ready = true
	return nil
}

func (s *Syncer) setFloor(sequence int64) error {
	tmp := filepath.Join(s.cfg.Dir, floorFile+".tmp")
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(sequence, 10)+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.cfg.Dir, floorFile)); err != nil {
		return err
	}
	s.floor = sequence
	return nil
}

// Tick does one round: the repair, the key check, then the pointer, and then the
// removal of snapshots nothing holds. It returns the failure of a sync, which it
// has logged.
//
// @spec DIST-SYNC-001, DIST-SYNC-023
func (s *Syncer) Tick(ctx context.Context) error {
	if err := s.load(); err != nil {
		return err
	}
	keys, err := s.cfg.Keys()
	if err != nil {
		s.cfg.Log.DBSyncFailed(logging.DBSyncFailedEvent{Node: s.cfg.Node, ErrorCode: logging.ErrorInternal})
		return fmt.Errorf("the public keys cannot be read: %w", err)
	}
	s.repair(ctx, keys)
	s.revoke(keys)
	err = s.syncPointer(ctx, keys)
	s.cleanup()
	return err
}

// current is the snapshot current names, when it is a verified directory here.
func (s *Syncer) current() (string, bool) {
	target, err := os.Readlink(filepath.Join(s.cfg.Dir, pin.CurrentName))
	if err != nil {
		return "", false
	}
	if filepath.IsAbs(target) {
		if filepath.Clean(filepath.Dir(target)) != filepath.Clean(s.cfg.Dir) {
			return "", false
		}
		target = filepath.Base(target)
	}
	if target == "" || target != filepath.Base(target) || strings.HasPrefix(target, ".") {
		return "", false
	}
	if _, err := os.Stat(filepath.Join(s.cfg.Dir, target, pin.VerifiedName)); err != nil {
		return "", false
	}
	return target, true
}

func (s *Syncer) localManifest(id string) (Manifest, error) {
	data, err := os.ReadFile(filepath.Join(s.cfg.Dir, id, pin.ManifestName))
	if err != nil {
		return Manifest{}, err
	}
	return DecodeManifest(data)
}

// removeCurrent takes the current link away.
func (s *Syncer) removeCurrent() { _ = os.Remove(filepath.Join(s.cfg.Dir, pin.CurrentName)) }

// repair puts right what a crash left, and activates the newest snapshot on the
// node that can be trusted when nothing is current.
func (s *Syncer) repair(ctx context.Context, keys PublicKeys) {
	incoming := filepath.Join(s.cfg.Dir, pin.IncomingDir)
	clearDir(incoming)
	clearDir(filepath.Join(s.cfg.Dir, pin.DeletingDir))
	if _, ok := s.current(); ok {
		return
	}
	s.removeCurrent()
	var best string
	var bestSequence int64
	entries, _ := os.ReadDir(s.cfg.Dir) //nolint:errcheck // a missing directory has no candidates
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		m, err := s.trusted(e.Name(), keys)
		if err != nil || m.Sequence <= s.floor || m.Sequence <= bestSequence {
			continue
		}
		best, bestSequence = e.Name(), m.Sequence
	}
	if best == "" {
		return
	}
	if err := s.activateLocal(ctx, best); err != nil {
		s.cfg.Log.DBSyncFailed(logging.DBSyncFailedEvent{Node: s.cfg.Node, SnapshotID: best, ErrorCode: logging.ErrorInternal})
	}
}

// trusted reads a verified snapshot on the node and checks its signature.
func (s *Syncer) trusted(id string, keys PublicKeys) (Manifest, error) {
	root := filepath.Join(s.cfg.Dir, id)
	if _, err := os.Stat(filepath.Join(root, pin.VerifiedName)); err != nil {
		return Manifest{}, err
	}
	raw, err := os.ReadFile(filepath.Join(root, pin.ManifestName))
	if err != nil {
		return Manifest{}, err
	}
	sig, err := os.ReadFile(filepath.Join(root, pin.ManifestName+".sig"))
	if err != nil {
		return Manifest{}, err
	}
	m, err := DecodeManifest(raw)
	if err != nil {
		return Manifest{}, err
	}
	if err := keys.VerifyManifest(m.KeyID, raw, sig); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// revoke takes the current snapshot out of use when the key that signed it is no
// longer trusted.
//
// @spec DIST-SYNC-019
func (s *Syncer) revoke(keys PublicKeys) {
	id, ok := s.current()
	if !ok {
		return
	}
	if _, err := s.trusted(id, keys); err != nil {
		s.removeCurrent()
		reason := logging.ReasonSignatureInvalid
		if errors.Is(err, ErrKeyUnknown) {
			reason = logging.ReasonKeyUnknown
		}
		s.cfg.Log.DBSnapshotRejected(logging.DBSnapshotRejectedEvent{SnapshotID: id, Reason: reason})
	}
}

// activateLocal verifies a snapshot already on the node again and makes it current.
func (s *Syncer) activateLocal(ctx context.Context, id string) error {
	began := time.Now()
	m, err := s.localManifest(id)
	if err != nil {
		return err
	}
	if err := verifyBuilt(ctx, filepath.Join(s.cfg.Dir, id), m); err != nil {
		return err
	}
	return s.activate(id, m.Sequence, began)
}

// activate links current to a snapshot that is in place, and records its sequence.
//
// @spec DIST-SYNC-014
func (s *Syncer) activate(id string, sequence int64, began time.Time) error {
	previous, _ := s.current()
	if err := s.cfg.Platform.fault("link"); err != nil {
		return err
	}
	tmp := filepath.Join(s.cfg.Dir, ".current.tmp")
	_ = os.Remove(tmp)
	if err := os.Symlink(id, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.cfg.Dir, pin.CurrentName)); err != nil {
		return err
	}
	if err := syncDir(s.cfg.Dir); err != nil {
		return err
	}
	if err := s.cfg.Platform.fault("floor"); err != nil {
		return err
	}
	if err := s.setFloor(max(sequence, s.floor)); err != nil {
		return err
	}
	s.cfg.Log.DBSnapshotActivated(logging.DBSnapshotActivatedEvent{
		SnapshotID: id, PreviousSnapshotID: previous, Node: s.cfg.Node, Duration: time.Since(began),
	})
	s.failID = ""
	return nil
}

// reject logs a snapshot or database that failed a check.
func (s *Syncer) reject(id, database string, reason logging.ReasonCode) {
	s.cfg.Log.DBSnapshotRejected(logging.DBSnapshotRejectedEvent{SnapshotID: id, Database: database, Reason: reason})
}

func readSmall(ctx context.Context, store Reader, key string) ([]byte, error) {
	body, _, err := store.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	return io.ReadAll(io.LimitReader(body, maxSmallObject))
}

// syncPointer reads the pointer and makes what it names current.
func (s *Syncer) syncPointer(ctx context.Context, keys PublicKeys) error {
	now := s.cfg.Now()
	raw, err := readSmall(ctx, s.cfg.Store, PointerKey)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return s.failed(ctx, "", err)
	}
	var p Pointer
	if json.Unmarshal(raw, &p) != nil {
		s.reject("", "", logging.ReasonSignatureInvalid)
		return nil
	}
	if err := keys.VerifyPointer(p); err != nil {
		s.reject(p.ID, "", signatureReason(err))
		return nil
	}
	if id, ok := s.current(); ok {
		if local, err := os.ReadFile(filepath.Join(s.cfg.Dir, id, pin.ManifestName)); err == nil && sum(local) == p.ManifestSHA256 {
			s.failID = ""
			return nil // the node holds it
		}
	}
	if p.Sequence <= s.floor {
		s.reject(p.ID, "", logging.ReasonSnapshotNotNewer)
		return nil
	}
	if p.ID == s.failID && now.Before(s.next) {
		return nil
	}
	manifestRaw, err := readSmall(ctx, s.cfg.Store, ManifestKey(p.ID))
	if err != nil {
		return s.failed(ctx, p.ID, err)
	}
	signature, err := readSmall(ctx, s.cfg.Store, SignatureKey(p.ID))
	if err != nil {
		return s.failed(ctx, p.ID, err)
	}
	m, err := DecodeManifest(manifestRaw)
	derived, idErr := ID(manifestRaw)
	if sum(manifestRaw) != p.ManifestSHA256 || err != nil || idErr != nil || derived != p.ID || m.Sequence != p.Sequence {
		s.reject(p.ID, "", logging.ReasonChecksumMismatch)
		return nil
	}
	if err := keys.VerifyManifest(m.KeyID, manifestRaw, signature); err != nil {
		s.reject(p.ID, "", signatureReason(err))
		return nil
	}
	if m.PublishedAt.After(now.Add(futureTolerance)) {
		s.reject(p.ID, "", logging.ReasonSnapshotFromFuture)
		return nil
	}
	for _, d := range m.Databases {
		if d.Built.After(now.Add(futureTolerance)) {
			s.reject(p.ID, d.Name, logging.ReasonSnapshotFromFuture)
			return nil
		}
	}
	if s.failID != p.ID {
		s.failID, s.wait = p.ID, 0
	}
	if outcome := s.install(ctx, p.ID, m, manifestRaw, signature); outcome != nil {
		if ctx.Err() != nil {
			return ctx.Err() // told to stop: nothing failed, and the next start repairs what is left
		}
		s.backoff(now)
		if outcome.rejection != "" {
			s.reject(p.ID, outcome.database, outcome.rejection)
			return nil
		}
		return s.failed(ctx, p.ID, outcome.err)
	}
	return nil
}

func signatureReason(err error) logging.ReasonCode {
	if errors.Is(err, ErrKeyUnknown) {
		return logging.ReasonKeyUnknown
	}
	return logging.ReasonSignatureInvalid
}

func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// backoff sets how long to wait before this snapshot is tried again: the sync
// interval, doubling to ten minutes, or the interval if that is longer.
//
// @spec DIST-SYNC-017
func (s *Syncer) backoff(now time.Time) {
	if s.wait == 0 {
		s.wait = s.cfg.Interval
	} else {
		s.wait = min(s.wait*2, maxBackoff)
	}
	s.next = now.Add(max(s.wait, s.cfg.Interval))
}

// failed logs a failure of a sync and returns it.
func (s *Syncer) failed(ctx context.Context, id string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	code := logging.ErrorInternal
	var se *storeError
	switch {
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, errDiskFull):
		code = logging.ErrorDiskFull
	case errors.As(err, &se), errors.Is(err, ErrNotFound):
		code = logging.ErrorStorageUnavailable
	}
	s.cfg.Log.DBSyncFailed(logging.DBSyncFailedEvent{Node: s.cfg.Node, SnapshotID: id, ErrorCode: code})
	return err
}

var errDiskFull = errors.New("the disk has no room for the snapshot")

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
		if err := s.activateLocal(ctx, id); err != nil {
			return &outcome{err: err}
		}
		return nil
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
	if err := verifyBuilt(ctx, build, m); err != nil {
		return failure("", err)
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

var errChecksum = errors.New("a digest does not match the manifest")

// linkSources finds, for each database of the manifest, a verified snapshot on the
// node that holds the same archive.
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
				if have.Name == want.Name && have.SHA256 == want.SHA256 {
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

// download fetches a database's archive and unpacks it into build.
func (s *Syncer) download(ctx context.Context, build string, d Database) error {
	if err := s.cfg.Platform.fault("download:" + d.Name); err != nil {
		return err
	}
	body, _, err := s.cfg.Store.Get(ctx, DatabaseKey(d.Name, d.SHA256))
	if err != nil {
		return &storeError{err}
	}
	defer func() { _ = body.Close() }()
	digest, err := unpack(body, d, build)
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
// else, and each database as the updater checked it.
//
// @spec DIST-SYNC-012
func verifyBuilt(ctx context.Context, root string, m Manifest) error {
	allowed := map[string]bool{
		pin.ManifestName: true, pin.ManifestName + ".sig": true, pin.LockName: true, pin.VerifiedName: true,
		pin.RetiredName: true,
	}
	for _, d := range m.Databases {
		for _, f := range d.Files {
			allowed[f.Path] = true
			if err := checkFile(filepath.Join(root, filepath.FromSlash(f.Path)), f); err != nil {
				return err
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

func checkFile(path string, f File) error {
	in, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%w: %v", errChecksum, err)
	}
	defer func() { _ = in.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, in)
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

// clearDir removes everything in a directory, whatever its permissions.
func clearDir(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		root := filepath.Join(dir, e.Name())
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
		_ = os.RemoveAll(root)
	}
}

// cleanup removes snapshots that are not current, that no scan holds, and that
// could not be activated, and logs the ones that stay held too long.
//
// @spec DIST-SYNC-015, DIST-SYNC-016
func (s *Syncer) cleanup() {
	current, _ := s.current()
	entries, err := os.ReadDir(s.cfg.Dir)
	if err != nil {
		return
	}
	now := s.cfg.Now()
	for _, e := range entries {
		id := e.Name()
		if !e.IsDir() || strings.HasPrefix(id, ".") || id == current {
			continue
		}
		root := filepath.Join(s.cfg.Dir, id)
		if m, err := s.localManifest(id); err == nil && m.Sequence > s.floor {
			if _, err := os.Stat(filepath.Join(root, pin.VerifiedName)); err == nil {
				continue // it can still be made current
			}
		}
		retired := filepath.Join(root, pin.RetiredName)
		if _, err := os.Stat(retired); err != nil {
			_ = os.WriteFile(retired, []byte(now.UTC().Format(time.RFC3339)+"\n"), 0o644)
		}
		removed, err := pin.Remove(s.cfg.Dir, id)
		if err != nil {
			continue
		}
		if removed {
			s.cfg.Log.DBSnapshotRemoved(logging.DBSnapshotRemovedEvent{SnapshotID: id, Node: s.cfg.Node})
			continue
		}
		data, err := os.ReadFile(retired)
		if err != nil {
			continue
		}
		at, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
		if err == nil && now.Sub(at) > s.cfg.HoldLimit {
			s.cfg.Log.DBSnapshotHeld(logging.DBSnapshotHeldEvent{SnapshotID: id, Node: s.cfg.Node, HeldMinutes: int(now.Sub(at) / time.Minute)})
		}
	}
}

// CheckStale logs db.stale for each database of the current snapshot past its
// maximum age.
//
// @spec DIST-SYNC-022, OBS-DATA-006
func (s *Syncer) CheckStale() {
	id, ok := s.current()
	if !ok {
		return
	}
	m, err := s.localManifest(id)
	if err != nil {
		return
	}
	now := s.cfg.Now()
	for _, d := range m.Databases {
		if age := now.Sub(d.Built); age > s.cfg.MaxAge {
			s.cfg.Log.DBStale(logging.DBStaleEvent{Node: s.cfg.Node, Database: d.Name, SnapshotID: id, AgeHours: int(age / time.Hour)})
		}
	}
}

// Run takes the directory's lock, starts, then ticks every interval and checks
// staleness hourly until ctx ends.
//
// @spec DIST-SYNC-030
func (s *Syncer) Run(ctx context.Context) error {
	if err := os.MkdirAll(s.cfg.Dir, 0o755); err != nil {
		return s.refuse(err)
	}
	unlock, err := lockFile(filepath.Join(s.cfg.Dir, ".sync.lock"))
	if err != nil {
		return s.refuse(fmt.Errorf("another node sync holds the directory: %w", err))
	}
	defer unlock()
	if err := s.Start(ctx); err != nil {
		return err
	}
	tick := time.NewTicker(s.cfg.Interval)
	stale := time.NewTicker(time.Hour)
	defer tick.Stop()
	defer stale.Stop()
	_ = s.Tick(ctx) //nolint:errcheck // a failure is logged, and the next tick tries again
	s.CheckStale()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			_ = s.Tick(ctx) //nolint:errcheck // as above
		case <-stale.C:
			s.CheckStale()
		}
	}
}
