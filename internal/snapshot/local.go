package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
)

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
//
// @spec DIST-SYNC-018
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
		if err != nil || m.Sequence < s.floor || (best != "" && m.Sequence <= bestSequence) {
			continue
		}
		best, bestSequence = e.Name(), m.Sequence
	}
	if best == "" {
		return
	}
	if err := s.activateLocal(ctx, best); err != nil && ctx.Err() == nil {
		var damaged *damagedError
		if !errors.As(err, &damaged) { // a damaged snapshot is logged as rejected
			s.cfg.Log.DBSyncFailed(logging.DBSyncFailedEvent{Node: s.cfg.Node, SnapshotID: best, ErrorCode: logging.ErrorInternal})
		}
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
		s.cfg.Log.DBSnapshotRejected(logging.DBSnapshotRejectedEvent{SnapshotID: id, Reason: signatureReason(err)})
	}
}

// damagedError is a snapshot on the node that failed its second verification,
// which has been logged and taken out of use.
type damagedError struct{ err error }

func (e *damagedError) Error() string { return "the snapshot on the node is damaged: " + e.err.Error() }
func (e *damagedError) Unwrap() error { return e.err }

// activateLocal verifies a snapshot already on the node again and makes it
// current. One that fails the verification is damaged on this node's disk: it is
// logged, loses its mark of being verified so that nothing links from it or tries
// it again, and is removed as soon as no scan holds it.
//
// @spec DIST-SYNC-025, DIST-SYNC-033
func (s *Syncer) activateLocal(ctx context.Context, id string) error {
	began := time.Now()
	m, err := s.localManifest(id)
	if err != nil {
		return err
	}
	if err := verifyBuilt(ctx, filepath.Join(s.cfg.Dir, id), m, s.progress); err != nil {
		refused := failure("", err)
		if refused.rejection == "" || ctx.Err() != nil {
			return err
		}
		s.reject(id, refused.database, refused.rejection)
		root := filepath.Join(s.cfg.Dir, id)
		_ = os.Chmod(root, 0o755)
		_ = os.Remove(filepath.Join(root, pin.VerifiedName))
		if removed, err := pin.Remove(s.cfg.Dir, id); err == nil && removed {
			s.cfg.Log.DBSnapshotRemoved(logging.DBSnapshotRemovedEvent{SnapshotID: id, Node: s.cfg.Node})
		}
		return &damagedError{err}
	}
	return s.activate(id, m.Sequence, began)
}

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
		if m, err := s.localManifest(id); err == nil && m.Sequence >= s.floor {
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
