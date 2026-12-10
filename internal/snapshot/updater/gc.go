package updater

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

const (
	keptManifests = 24
	expiry        = 24 * time.Hour
)

// stored is what the store holds of one snapshot.
type stored struct {
	id          string
	keys        []string
	hasManifest bool
	read        bool // the manifest was read and decoded
	manifest    snapshot.Manifest
	modified    time.Time // of the newest of its objects
}

// expire removes what has expired, after a run that published. It removes only
// what it can show to be unused: a manifest it could not read is kept, and while
// any kept manifest is unread no archive is removed, since that manifest may name
// it. A failure is logged and ends nothing: the next run that publishes tries again.
//
// @spec DIST-UPD-017, DIST-UPD-033
func (u *Updater) expire(ctx context.Context, currentID string, currentSequence int64) {
	now := u.cfg.Now()
	logged := false
	failed := func() {
		if !logged && ctx.Err() == nil {
			logged = true
			u.cfg.Log.DependencyFailed(logging.DependencyFailedEvent{Dependency: logging.DependencyS3, ErrorCode: logging.ErrorStorageUnavailable})
		}
	}
	remove := func(key string) {
		if err := u.call(ctx, func(ctx context.Context) error { return u.cfg.Store.Delete(ctx, key) }); err != nil {
			failed()
		}
	}

	var objects []snapshot.Object
	err := u.call(ctx, func(ctx context.Context) (err error) {
		objects, err = u.cfg.Store.List(ctx, "snapshots/")
		return err
	})
	if err != nil {
		failed()
		return
	}
	byID := map[string]*stored{}
	for _, o := range objects {
		parts := strings.Split(o.Key, "/")
		if len(parts) != 3 {
			continue
		}
		e := byID[parts[1]]
		if e == nil {
			e = &stored{id: parts[1]}
			byID[parts[1]] = e
		}
		e.keys = append(e.keys, o.Key)
		if o.Modified.After(e.modified) {
			e.modified = o.Modified
		}
		if parts[2] != "manifest.json" {
			continue
		}
		e.hasManifest = true
		raw, _, err := snapshot.ReadSmall(ctx, u.cfg.Store, o.Key, u.cfg.CallTimeout)
		if err == nil {
			e.manifest, err = snapshot.DecodeManifest(raw)
		}
		if err != nil {
			failed()
			continue
		}
		e.read = true
	}

	kept := map[string]bool{currentID: true}
	var lower []*stored
	for _, e := range byID {
		recent := now.Sub(e.modified) <= expiry
		switch {
		case e.id == currentID:
		case !e.hasManifest:
			kept[e.id] = recent // a signature by itself names nothing
		case !e.read:
			kept[e.id] = true // what it names is not known
		case e.manifest.Sequence < currentSequence:
			lower = append(lower, e)
		default:
			kept[e.id] = recent // a run in progress
		}
	}
	slices.SortFunc(lower, func(a, b *stored) int { return cmp.Compare(b.manifest.Sequence, a.manifest.Sequence) })
	for i, e := range lower {
		kept[e.id] = i < keptManifests
	}

	named := map[string]bool{}
	allRead := true
	for id, e := range byID {
		if !kept[id] {
			for _, key := range e.keys {
				remove(key)
			}
			continue
		}
		if e.hasManifest && !e.read {
			allRead = false
		}
		for _, d := range e.manifest.Databases {
			named[snapshot.DatabaseKey(d.Name, d.SHA256)] = true
		}
	}
	if current := byID[currentID]; current == nil || !current.read {
		allRead = false // the snapshot just published must be among what was read
	}
	if !allRead {
		return
	}
	var archives []snapshot.Object
	err = u.call(ctx, func(ctx context.Context) (err error) {
		archives, err = u.cfg.Store.List(ctx, "databases/")
		return err
	})
	if err != nil {
		failed()
		return
	}
	for _, o := range archives {
		if !named[o.Key] && now.Sub(o.Modified) > expiry {
			remove(o.Key)
		}
	}
}
