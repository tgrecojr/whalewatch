package snapshot

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	syncLockName = ".sync.lock"
	// AliveName is the file a running node sync writes the time to as it works.
	AliveName = ".sync.alive"
	// How often the file is written while bytes move.
	aliveEvery = 10 * time.Second
	// A node sync is alive when it wrote the file within this long, or within
	// this many intervals, whichever is longer.
	aliveFloor     = 10 * time.Minute
	aliveIntervals = 5
)

// beat writes the time to .sync.alive: always when forced, and otherwise only
// when ten seconds have passed since it was last written. A write that fails is
// left for the next: the check then finds the file old, which is what it is.
//
// @spec DIST-SYNC-036
func (s *Syncer) beat(force bool) {
	now := s.cfg.Now()
	if !force && now.Sub(s.beatAt) < aliveEvery {
		return
	}
	s.beatAt = now
	tmp := filepath.Join(s.cfg.Dir, AliveName+".tmp")
	if err := os.WriteFile(tmp, []byte(now.UTC().Format(time.RFC3339Nano)+"\n"), 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, filepath.Join(s.cfg.Dir, AliveName))
}

// progress is called as bytes move in a download or a verification.
func (s *Syncer) progress() { s.beat(false) }

// SyncAlive says whether the node sync of dir wrote .sync.alive recently enough,
// for a sync of that interval, to be one that is still moving. It writes nothing.
//
// @spec DIST-SYNC-031
func SyncAlive(dir string, interval time.Duration, now time.Time) bool {
	data, err := os.ReadFile(filepath.Join(dir, AliveName))
	if err != nil {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
	if err != nil {
		return false
	}
	return now.Sub(at) <= max(aliveFloor, aliveIntervals*interval)
}
