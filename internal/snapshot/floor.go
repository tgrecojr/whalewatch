package snapshot

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
)

const floorFile = ".floor"

// load prepares the directory and reads the floor, once. A floor file that is
// empty or not a number is no floor: the snapshots on the node say what it was.
//
// @spec DIST-SYNC-024, DIST-SYNC-028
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
		floor, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
		if err != nil || floor < 0 {
			floor = 0
			s.cfg.Log.DBSyncFailed(logging.DBSyncFailedEvent{Node: s.cfg.Node, ErrorCode: logging.ErrorInternal})
		}
		s.floor = floor
	}
	s.ready = true
	return nil
}

// setFloor writes the floor so that it survives a loss of power: a new file,
// flushed, renamed over the old, and the directory flushed.
func (s *Syncer) setFloor(sequence int64) error {
	tmp := filepath.Join(s.cfg.Dir, floorFile+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(strconv.FormatInt(sequence, 10) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.cfg.Dir, floorFile)); err != nil {
		return err
	}
	if err := syncDir(s.cfg.Dir); err != nil {
		return err
	}
	s.floor = sequence
	return nil
}

// raiseFloor raises the floor to the highest sequence among the verified
// snapshots on the node that a listed key signed, which is where it was before a
// floor file was lost or left behind.
func (s *Syncer) raiseFloor(keys PublicKeys) error {
	highest := s.floor
	entries, _ := os.ReadDir(s.cfg.Dir) //nolint:errcheck // a missing directory holds no snapshot
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if m, err := s.trusted(e.Name(), keys); err == nil && m.Sequence > highest {
			highest = m.Sequence
		}
	}
	if highest > s.floor {
		return s.setFloor(highest)
	}
	return nil
}

// floorFor is the floor a pointer must be above. It is the node's floor, except
// for the one snapshot the node itself began to activate: a pointer at the floor
// that names, by ID and manifest digest, a verified snapshot on the node.
//
// @spec DIST-SYNC-003
func (s *Syncer) floorFor(p Pointer) int64 {
	if p.Sequence != s.floor {
		return s.floor
	}
	root := filepath.Join(s.cfg.Dir, p.ID)
	if _, err := os.Stat(filepath.Join(root, pin.VerifiedName)); err != nil {
		return s.floor
	}
	local, err := os.ReadFile(filepath.Join(root, pin.ManifestName))
	if err != nil || sum(local) != p.ManifestSHA256 {
		return s.floor
	}
	return s.floor - 1
}

// activate records a snapshot's sequence as the floor and then links current to
// the snapshot, which is in place. The floor is written first, so that a write
// that fails can leave it ahead of current but never behind.
//
// @spec DIST-SYNC-014
func (s *Syncer) activate(id string, sequence int64, began time.Time) error {
	previous, _ := s.current()
	if err := s.cfg.Platform.fault("floor"); err != nil {
		return err
	}
	if sequence > s.floor {
		if err := s.setFloor(sequence); err != nil {
			return err
		}
	}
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
	s.cfg.Log.DBSnapshotActivated(logging.DBSnapshotActivatedEvent{
		SnapshotID: id, PreviousSnapshotID: previous, Node: s.cfg.Node, Duration: time.Since(began),
	})
	s.failID = ""
	return nil
}
