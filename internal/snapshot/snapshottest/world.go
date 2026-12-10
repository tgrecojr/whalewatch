package snapshottest

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/updater"
)

// Clock is a clock a test moves. A clock made with Follow keeps the time of another
// and is moved by an offset from it.
type Clock struct {
	mu     sync.Mutex
	t      time.Time
	parent *Clock
	offset time.Duration
}

// Follow makes a clock that runs with another, as a node's clock runs with the
// world's until a test moves it.
func Follow(parent *Clock) *Clock { return &Clock{parent: parent} }

// Now is the time.
func (c *Clock) Now() time.Time {
	if c.parent != nil {
		c.mu.Lock()
		offset := c.offset
		c.mu.Unlock()
		return c.parent.Now().Add(offset)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Advance moves the clock on.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.parent != nil {
		c.offset += d
		return
	}
	c.t = c.t.Add(d)
}

// Set moves the clock to a time.
func (c *Clock) Set(t time.Time) {
	if c.parent != nil {
		c.mu.Lock()
		c.offset = t.Sub(c.parent.Now())
		c.mu.Unlock()
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// Start is the time every World begins at.
var Start = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

// World is a store, an upstream, an updater's key, and a node's key list.
type World struct {
	T        *testing.T
	Store    *MemStore
	Up       *Upstream
	Key      Key
	NodeKeys []Key // what the nodes trust
	// UpdaterKeys are the keys, besides its own, whose snapshots the updater
	// builds on.
	UpdaterKeys []Key
	Clock       *Clock
	MaxAge      time.Duration
	UpLog       *logging.Logger
	UpOut       *Log
}

// NewWorld makes a world at Start in which Grype built its database 4 hours ago,
// Trivy 3 hours ago, and the Java database 6 hours ago.
func NewWorld(t *testing.T) *World {
	t.Helper()
	clock := &Clock{t: Start}
	store := NewMemStore()
	store.Now = clock.Now
	key := NewKey(t, "key-1")
	log, out := NewLog(logging.ServiceDBUpdater)
	return &World{
		T: t, Store: store, Clock: clock, Key: key, NodeKeys: []Key{key}, MaxAge: 48 * time.Hour, UpLog: log, UpOut: out,
		Up: NewUpstream(Start.Add(-4*time.Hour), Start.Add(-3*time.Hour), Start.Add(-6*time.Hour)),
	}
}

// Updater makes an updater for the world.
func (w *World) Updater() *updater.Updater {
	trusted := snapshot.PublicKeys{}
	for _, k := range w.UpdaterKeys {
		trusted[k.ID] = k.Public
	}
	return updater.New(updater.Config{
		Store: w.Store, Fetcher: w.Up, Key: w.Key.Private, KeyID: w.Key.ID, MaxAge: w.MaxAge, Trusted: trusted,
		Tools: snapshot.Tools{Grype: "0.122.1", Trivy: "0.77.0"}, Scratch: w.T.TempDir(),
		MaxFileBytes: map[string]int64{snapshot.Grype: 1 << 20, snapshot.Trivy: 1 << 20, snapshot.TrivyJava: 1 << 20},
		Now:          w.Clock.Now, Log: w.UpLog,
	})
}

// Publish runs the updater and requires that it succeeds.
func (w *World) Publish() updater.Result {
	w.T.Helper()
	res, err := w.Updater().Run(context.Background())
	if err != nil {
		w.T.Fatalf("the updater's run failed: %v", err)
	}
	return res
}

// Pointer is the store's current pointer.
func (w *World) Pointer() snapshot.Pointer {
	w.T.Helper()
	var p snapshot.Pointer
	if err := json.Unmarshal(w.Store.Raw(snapshot.PointerKey), &p); err != nil {
		w.T.Fatalf("the pointer is not there or not JSON: %v", err)
	}
	return p
}

// Manifest is the manifest the pointer names, as stored.
func (w *World) Manifest() (snapshot.Manifest, []byte) {
	w.T.Helper()
	raw := w.Store.Raw(snapshot.ManifestKey(w.Pointer().ID))
	m, err := snapshot.DecodeManifest(raw)
	if err != nil {
		w.T.Fatalf("the manifest does not decode: %v", err)
	}
	return m, raw
}

// Forgery is a snapshot written straight into the store by someone who is not the
// updater, or by an updater that is wrong.
type Forgery struct {
	// Mutate changes the manifest, which starts as the current one with the
	// sequence one higher and the publication time now.
	Mutate func(*snapshot.Manifest)
	// Archives replace the archives of databases, by name, and the manifest's
	// entry is set to describe them, without files.
	Archives map[string][]byte
	// Databases replace the manifest's entry for a database, by name.
	Databases map[string]snapshot.Database
	// Key signs it instead of the updater's.
	Key *Key
	// Pointer changes the pointer before it is written.
	Pointer func(*snapshot.Pointer)
	// BadSignature signs other bytes.
	BadSignature bool
	// NoPointer leaves the pointer as it was.
	NoPointer bool
}

// Forge writes a snapshot as the forgery says and returns its ID.
func (w *World) Forge(f Forgery) string {
	w.T.Helper()
	m, _ := w.Manifest()
	m.Sequence++
	m.PublishedAt = w.Clock.Now().UTC().Truncate(time.Second)
	key := w.Key
	if f.Key != nil {
		key = *f.Key
	}
	m.KeyID = key.ID
	for i, d := range m.Databases {
		if replacement, ok := f.Databases[d.Name]; ok {
			m.Databases[i] = replacement
		}
		if archive, ok := f.Archives[d.Name]; ok {
			m.Databases[i].SHA256, m.Databases[i].Size = Sum(archive), int64(len(archive))
			w.Store.Set(snapshot.DatabaseKey(d.Name, Sum(archive)), archive)
		}
	}
	if f.Mutate != nil {
		f.Mutate(&m)
	}
	raw, err := m.Encode()
	if err != nil {
		w.T.Fatal(err)
	}
	id, err := snapshot.ID(raw)
	if err != nil {
		w.T.Fatal(err)
	}
	signed := raw
	if f.BadSignature {
		signed = append(bytes.Clone(raw), '\n')
	}
	w.Store.Set(snapshot.ManifestKey(id), raw)
	w.Store.Set(snapshot.SignatureKey(id), snapshot.SignManifest(key.Private, signed))
	if !f.NoPointer {
		p := snapshot.NewPointer(key.Private, key.ID, id, m.Sequence, Sum(raw))
		if f.Pointer != nil {
			f.Pointer(&p)
		}
		data, err := json.Marshal(p)
		if err != nil {
			w.T.Fatal(err)
		}
		w.Store.Set(snapshot.PointerKey, data)
	}
	return id
}

// NodeOptions shape a node.
type NodeOptions struct {
	Dir        string // a new temporary directory when empty
	Platform   snapshot.Platform
	Interval   time.Duration // 1 minute when zero
	HoldLimit  time.Duration // 15 minutes when zero
	DiskMargin int64
	Clock      *Clock // one that follows the world's when nil
}

// Node is a node sync, its directory, and its log.
type Node struct {
	Dir    string
	Syncer *snapshot.Syncer
	Clock  *Clock
	Log    *Log
	Config snapshot.SyncConfig
}

// NewNode makes a node sync that trusts the world's node keys, which a test can
// change while the node runs.
func (w *World) NewNode(o NodeOptions) *Node {
	w.T.Helper()
	if o.Dir == "" {
		o.Dir = filepath.Join(w.T.TempDir(), "snapshots")
	}
	if o.Interval == 0 {
		o.Interval = time.Minute
	}
	if o.HoldLimit == 0 {
		o.HoldLimit = 15 * time.Minute
	}
	if o.Clock == nil {
		o.Clock = Follow(w.Clock)
	}
	log, out := NewLog(logging.ServiceDBSync)
	cfg := snapshot.SyncConfig{
		Store: w.Store, Dir: o.Dir, Node: "node-1", Interval: o.Interval, HoldLimit: o.HoldLimit, MaxAge: w.MaxAge,
		DiskMargin: o.DiskMargin, Now: o.Clock.Now, Log: log, Platform: o.Platform,
		Keys: func() (snapshot.PublicKeys, error) { return snapshot.ParsePublicKeys(PublicFile(w.NodeKeys...)) },
	}
	return &Node{Dir: o.Dir, Syncer: snapshot.NewSyncer(cfg), Clock: o.Clock, Log: out, Config: cfg}
}

// Current is the ID the node's current link names, or "".
func (n *Node) Current() string {
	target, err := os.Readlink(filepath.Join(n.Dir, "current"))
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

// Snapshots are the IDs of the snapshots in the node's directory.
func (n *Node) Snapshots() []string {
	entries, err := os.ReadDir(n.Dir)
	if err != nil {
		return nil
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() && e.Name()[0] != '.' {
			ids = append(ids, e.Name())
		}
	}
	return ids
}

// Names lists the names in one of the node's subdirectories, such as ".incoming".
func (n *Node) Names(sub string) []string {
	entries, _ := os.ReadDir(filepath.Join(n.Dir, sub)) //nolint:errcheck // a missing directory has none
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}
