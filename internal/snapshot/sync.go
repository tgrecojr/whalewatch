package snapshot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
)

// ErrRefused is why a node sync will not start.
var ErrRefused = errors.New("the node sync refuses to start")

const (
	maxBackoff = 10 * time.Minute
	// How long a request for a pointer, a manifest, or a signature may take, and
	// how long the download of an archive may go without a byte.
	defaultCallTimeout = time.Minute
	defaultStallLimit  = 2 * time.Minute
	// How often an absent pointer is logged.
	absentInterval = time.Hour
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
	// CallTimeout is how long a small read of the store may take, a minute when
	// zero; StallLimit is how long a download may go without a byte, two minutes
	// when zero.
	CallTimeout time.Duration
	StallLimit  time.Duration
	Now         func() time.Time
	Log         *logging.Logger
	Platform    Platform
}

// Syncer is a node sync.
type Syncer struct {
	cfg    SyncConfig
	ready  bool
	floor  int64
	failID string
	wait   time.Duration
	next   time.Time
	// distrust holds the digests of archives whose files on this node failed a
	// verification after they were linked, which are not linked again.
	distrust map[string]bool
	// absentAt is when an absent pointer was last logged, zero when the pointer
	// was there at the last look.
	absentAt time.Time
	// beatAt is when .sync.alive was last written.
	beatAt time.Time
}

// NewSyncer makes a node sync.
func NewSyncer(cfg SyncConfig) *Syncer {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Interval <= 0 {
		cfg.Interval = time.Minute
	}
	if cfg.CallTimeout <= 0 {
		cfg.CallTimeout = defaultCallTimeout
	}
	if cfg.StallLimit <= 0 {
		cfg.StallLimit = defaultStallLimit
	}
	return &Syncer{cfg: cfg, distrust: map[string]bool{}}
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
	s.beat(true)
	if err := s.load(); err != nil {
		return err
	}
	keys, err := s.cfg.Keys()
	if err != nil {
		return err
	}
	if err := s.raiseFloor(keys); err != nil {
		return err
	}
	s.repair(ctx, keys)
	s.revoke(keys)
	return nil
}

// Tick does one round: the repair, the key check, then the pointer, and then the
// removal of snapshots nothing holds. It returns the failure of a sync, which it
// has logged.
//
// @spec DIST-SYNC-001, DIST-SYNC-023, DIST-SYNC-036
func (s *Syncer) Tick(ctx context.Context) error {
	s.beat(true)
	defer s.beat(true)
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

// reject logs a snapshot or database that failed a check.
func (s *Syncer) reject(id, database string, reason logging.ReasonCode) {
	s.cfg.Log.DBSnapshotRejected(logging.DBSnapshotRejectedEvent{SnapshotID: id, Database: database, Reason: reason})
}

// readSmall reads a pointer, a manifest, or a signature within the time a call
// may take. Whatever stops it, but an object that is not there, is the store's
// failure.
func (s *Syncer) readSmall(ctx context.Context, key string) ([]byte, error) {
	data, _, err := ReadSmall(ctx, s.cfg.Store, key, s.cfg.CallTimeout)
	var se *storeError
	if err != nil && !errors.Is(err, ErrNotFound) && !errors.As(err, &se) {
		err = &storeError{err}
	}
	return data, err
}

// absent logs a store that holds no pointer, the first time and then hourly.
//
// @spec DIST-SYNC-035
func (s *Syncer) absent(now time.Time) {
	if s.absentAt.IsZero() || now.Sub(s.absentAt) >= absentInterval {
		s.absentAt = now
		s.cfg.Log.DBSyncFailed(logging.DBSyncFailedEvent{Node: s.cfg.Node, ErrorCode: logging.ErrorSnapshotNotPublished})
	}
}

// syncPointer reads the pointer and makes what it names current.
func (s *Syncer) syncPointer(ctx context.Context, keys PublicKeys) error {
	now := s.cfg.Now()
	raw, err := s.readSmall(ctx, PointerKey)
	if errors.Is(err, ErrNotFound) {
		s.absent(now)
		return nil
	}
	if err != nil {
		return s.failed(ctx, "", err)
	}
	s.absentAt = time.Time{}
	p, rejection := CheckPointer(raw, keys)
	if rejection != nil {
		s.reject("", "", rejection.Reason)
		return nil
	}
	if id, ok := s.current(); ok {
		if local, err := os.ReadFile(filepath.Join(s.cfg.Dir, id, pin.ManifestName)); err == nil && sum(local) == p.ManifestSHA256 {
			s.failID = ""
			return nil // the node holds it
		}
	}
	floor := s.floorFor(p)
	if p.Sequence <= floor {
		s.reject(p.ID, "", logging.ReasonSnapshotNotNewer)
		return nil
	}
	if p.ID == s.failID && now.Before(s.next) {
		return nil
	}
	manifestRaw, err := s.readSmall(ctx, ManifestKey(p.ID))
	if err != nil {
		return s.failed(ctx, p.ID, err)
	}
	signature, err := s.readSmall(ctx, SignatureKey(p.ID))
	if err != nil {
		return s.failed(ctx, p.ID, err)
	}
	m, rejection := Check(raw, manifestRaw, signature, keys, floor, now)
	if rejection != nil {
		s.reject(p.ID, rejection.Database, rejection.Reason)
		return nil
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
//
// @spec DIST-SYNC-034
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
	unlock, err := lockFile(filepath.Join(s.cfg.Dir, syncLockName))
	if err != nil {
		return s.refuse(fmt.Errorf("another node sync holds the directory: %w", err))
	}
	defer unlock()
	if err := s.Start(ctx); err != nil {
		return err
	}
	s.cfg.Log.ServiceStarted() // @spec OBS-DATA-008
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
