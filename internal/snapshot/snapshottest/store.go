// Package snapshottest is what the tests of database distribution share: an
// in-memory store with failures that can be injected, a fake upstream that builds
// databases, keys, and a captured log. Nothing here reaches the network.
package snapshottest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

// MemStore is an in-memory store that behaves as S3 does for what the updater and
// the node sync use: reads, writes that never replace an object, a pointer that is
// replaced only if its entity tag is still the expected one, and listings.
type MemStore struct {
	mu      sync.Mutex
	objects map[string]*object
	etag    int
	// Now stamps the objects written. It is the real clock when nil.
	Now func() time.Time
	// Fail returns an error to make an operation ("get", "head", "put", "pointer",
	// "list", "delete") on a key fail.
	Fail func(op, key string) error
	// Before runs ahead of an operation, with the store unlocked, so that a test
	// can change the store at that moment.
	Before func(op, key string)
	// ProbeErr is what Probe returns.
	ProbeErr error

	Writes []string // keys written, in order, the pointer as "current.json"
	Gets   map[string]int
}

type object struct {
	sha      string // recorded only when the writer gave one
	data     []byte
	etag     string
	modified time.Time
}

// NewMemStore makes an empty store.
func NewMemStore() *MemStore {
	return &MemStore{objects: map[string]*object{}, Gets: map[string]int{}}
}

func (s *MemStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *MemStore) check(op, key string) error {
	if s.Before != nil {
		s.Before(op, key)
	}
	if s.Fail != nil {
		return s.Fail(op, key)
	}
	return nil
}

func describe(key string, o *object) snapshot.Object {
	return snapshot.Object{Key: key, Size: int64(len(o.data)), SHA256: o.sha, ETag: o.etag, Modified: o.modified}
}

func (s *MemStore) set(key string, data []byte) {
	s.etag++
	s.objects[key] = &object{data: bytes.Clone(data), etag: fmt.Sprintf("etag-%d", s.etag), modified: s.now()}
}

// Get implements the store.
func (s *MemStore) Get(ctx context.Context, key string) (io.ReadCloser, snapshot.Object, error) {
	if err := s.check("get", key); err != nil {
		return nil, snapshot.Object{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Gets[key]++
	o, ok := s.objects[key]
	if !ok {
		return nil, snapshot.Object{}, snapshot.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(bytes.Clone(o.data))), describe(key, o), nil
}

// Head implements the store.
func (s *MemStore) Head(ctx context.Context, key string) (snapshot.Object, error) {
	if err := s.check("head", key); err != nil {
		return snapshot.Object{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.objects[key]
	if !ok {
		return snapshot.Object{}, snapshot.ErrNotFound
	}
	return describe(key, o), nil
}

// PutIfAbsent implements the store. A checksum that does not match the body is an
// error, as S3 gives.
func (s *MemStore) PutIfAbsent(ctx context.Context, key string, body io.Reader, checksum string) (bool, error) {
	if err := s.check("put", key); err != nil {
		return false, err
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return false, err
	}
	if checksum != "" {
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != checksum {
			return false, fmt.Errorf("checksum of %s does not match", key)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.objects[key]; ok {
		return false, nil
	}
	s.set(key, data)
	s.objects[key].sha = checksum
	s.Writes = append(s.Writes, key)
	return true, nil
}

// PutPointer implements the store.
func (s *MemStore) PutPointer(ctx context.Context, body []byte, ifMatch string) error {
	if err := s.check("pointer", snapshot.PointerKey); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.objects[snapshot.PointerKey]
	switch {
	case ifMatch == "" && ok, ifMatch != "" && (!ok || current.etag != ifMatch):
		return snapshot.ErrConflict
	}
	s.set(snapshot.PointerKey, body)
	s.Writes = append(s.Writes, snapshot.PointerKey)
	return nil
}

// List implements the store.
func (s *MemStore) List(ctx context.Context, prefix string) ([]snapshot.Object, error) {
	if err := s.check("list", prefix); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []snapshot.Object
	for key, o := range s.objects {
		if strings.HasPrefix(key, prefix) {
			out = append(out, describe(key, o))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// Delete implements the store.
func (s *MemStore) Delete(ctx context.Context, key string) error {
	if err := s.check("delete", key); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.objects, key)
	return nil
}

// Set writes an object whatever is there, as someone with access to the bucket
// could.
func (s *MemStore) Set(key string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.set(key, data)
}

// Raw returns an object's bytes, or nil.
func (s *MemStore) Raw(key string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.objects[key]; ok {
		return bytes.Clone(o.data)
	}
	return nil
}

// Keys lists the keys under a prefix.
func (s *MemStore) Keys(prefix string) []string {
	objects, _ := s.List(context.Background(), prefix) //nolint:errcheck // a test helper
	var keys []string
	for _, o := range objects {
		keys = append(keys, o.Key)
	}
	return keys
}

// SetModified changes when an object was last modified.
func (s *MemStore) SetModified(key string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.objects[key]; ok {
		o.modified = at
	}
}

// ArchiveGets is how many archives have been read.
func (s *MemStore) ArchiveGets() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for key, count := range s.Gets {
		if strings.HasPrefix(key, "databases/") {
			n += count
		}
	}
	return n
}

// ResetCounts forgets the reads and writes so far.
func (s *MemStore) ResetCounts() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Gets, s.Writes = map[string]int{}, nil
}

// Probe implements the store: it returns ProbeErr, and a store of this kind
// enforces its conditions.
func (s *MemStore) Probe(ctx context.Context) error { return s.ProbeErr }
