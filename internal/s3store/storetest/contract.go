// Package storetest is the contract of the snapshot store, run against every
// implementation of it, so that the in-memory store the other components' tests
// use is held to the behavior of S3.
package storetest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/updater"
)

// Sum is the hexadecimal SHA-256 of data.
func Sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Pattern is a body of n bytes that repeats, so that a large body needs no memory.
type Pattern struct {
	N    int64
	read int64
}

// Read implements io.Reader.
func (p *Pattern) Read(b []byte) (int, error) {
	if p.read >= p.N {
		return 0, io.EOF
	}
	n := int64(len(b))
	if rest := p.N - p.read; n > rest {
		n = rest
	}
	for i := int64(0); i < n; i++ {
		b[i] = byte((p.read + i) * 7 % 251)
	}
	p.read += n
	return int(n), nil
}

// PatternSum is the SHA-256 of a Pattern of n bytes.
func PatternSum(n int64) string {
	h := sha256.New()
	_, _ = io.Copy(h, &Pattern{N: n}) //nolint:errcheck // hashing memory-free input cannot fail
	return hex.EncodeToString(h.Sum(nil))
}

// Failing returns n bytes of a Pattern and then fails.
type Failing struct {
	Pattern
	Err error
}

// Read implements io.Reader.
func (f *Failing) Read(b []byte) (int, error) {
	n, err := f.Pattern.Read(b)
	if errors.Is(err, io.EOF) {
		return n, f.Err
	}
	return n, err
}

// LargeBody is the size of the bodies that need more than one part.
const LargeBody = 70 << 20

func read(t *testing.T, s updater.Store, key string) ([]byte, snapshot.Object) {
	t.Helper()
	r, o, err := s.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("get %s: %v", key, err)
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read %s: %v", key, err)
	}
	return b, o
}

func put(t *testing.T, s updater.Store, key, body string) bool {
	t.Helper()
	made, err := s.PutIfAbsent(context.Background(), key, strings.NewReader(body), Sum([]byte(body)))
	if err != nil {
		t.Fatalf("put %s: %v", key, err)
	}
	return made
}

// Run runs the contract against stores that fresh makes, each empty and its own.
func Run(t *testing.T, fresh func(t *testing.T) updater.Store) {
	ctx := context.Background()

	// @spec STORE-SNAP-001
	t.Run("a missing object is not found", func(t *testing.T) {
		s := fresh(t)
		if _, _, err := s.Get(ctx, "nothing"); !errors.Is(err, snapshot.ErrNotFound) {
			t.Fatalf("Get: %v", err)
		}
		if _, err := s.Head(ctx, "nothing"); !errors.Is(err, snapshot.ErrNotFound) {
			t.Fatalf("Head: %v", err)
		}
	})

	// @spec STORE-SNAP-002, STORE-SNAP-003
	t.Run("an object reads back as it was written", func(t *testing.T) {
		s := fresh(t)
		before := time.Now().Add(-time.Minute)
		if !put(t, s, "a/b.txt", "hello") {
			t.Fatal("not created")
		}
		body, o := read(t, s, "a/b.txt")
		if string(body) != "hello" || o.Size != 5 || o.SHA256 != Sum([]byte("hello")) || o.ETag == "" || o.Key != "a/b.txt" {
			t.Fatalf("Get: %q %+v", body, o)
		}
		if o.Modified.Before(before) {
			t.Fatalf("modified %v", o.Modified)
		}
		h, err := s.Head(ctx, "a/b.txt")
		if err != nil || h.Size != 5 || h.SHA256 != o.SHA256 || h.ETag != o.ETag {
			t.Fatalf("Head: %+v %v", h, err)
		}
	})

	// @spec STORE-SNAP-002, STORE-SNAP-003
	t.Run("an object written without a digest reports none", func(t *testing.T) {
		s := fresh(t)
		made, err := s.PutIfAbsent(ctx, "plain", strings.NewReader("x"), "")
		if err != nil || !made {
			t.Fatalf("put: %v %v", made, err)
		}
		if o, err := s.Head(ctx, "plain"); err != nil || o.SHA256 != "" || o.Size != 1 {
			t.Fatalf("Head: %+v %v", o, err)
		}
	})

	// @spec STORE-SNAP-004
	t.Run("an existing key is left alone", func(t *testing.T) {
		s := fresh(t)
		put(t, s, "k", "first")
		if put(t, s, "k", "second") {
			t.Fatal("created over an object")
		}
		if body, _ := read(t, s, "k"); string(body) != "first" {
			t.Fatalf("body %q", body)
		}
	})

	// @spec STORE-SNAP-004
	t.Run("one of two writers of a key wins", func(t *testing.T) {
		s := fresh(t)
		var wg sync.WaitGroup
		var mu sync.Mutex
		won := 0
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				body := fmt.Sprintf("writer %d", i)
				made, err := s.PutIfAbsent(ctx, "race", strings.NewReader(body), Sum([]byte(body)))
				if err != nil {
					return // a conflict in progress may be reported as an error
				}
				if made {
					mu.Lock()
					won++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if won != 1 {
			t.Fatalf("%d writers created the object", won)
		}
	})

	// @spec STORE-SNAP-005
	t.Run("a wrong digest creates nothing", func(t *testing.T) {
		s := fresh(t)
		if _, err := s.PutIfAbsent(ctx, "bad", strings.NewReader("data"), Sum([]byte("other"))); err == nil {
			t.Fatal("accepted a wrong digest")
		}
		if _, err := s.Head(ctx, "bad"); !errors.Is(err, snapshot.ErrNotFound) {
			t.Fatalf("Head: %v", err)
		}
	})

	// @spec STORE-SNAP-005, STORE-SNAP-006
	t.Run("a large body is stored whole, and a wrong digest of one creates nothing", func(t *testing.T) {
		s := fresh(t)
		if _, err := s.PutIfAbsent(ctx, "big-bad", &Pattern{N: LargeBody}, Sum([]byte("other"))); err == nil {
			t.Fatal("accepted a wrong digest")
		}
		if _, err := s.Head(ctx, "big-bad"); !errors.Is(err, snapshot.ErrNotFound) {
			t.Fatalf("Head: %v", err)
		}
		sum := PatternSum(LargeBody)
		made, err := s.PutIfAbsent(ctx, "big", &Pattern{N: LargeBody}, sum)
		if err != nil || !made {
			t.Fatalf("put: %v %v", made, err)
		}
		o, err := s.Head(ctx, "big")
		if err != nil || o.Size != LargeBody || o.SHA256 != sum {
			t.Fatalf("Head: %+v %v", o, err)
		}
		r, _, err := s.Get(ctx, "big")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		h := sha256.New()
		if _, err := io.Copy(h, r); err != nil || hex.EncodeToString(h.Sum(nil)) != sum {
			t.Fatalf("content: %v", err)
		}
		if made, err := s.PutIfAbsent(ctx, "big", &Pattern{N: LargeBody}, sum); err != nil || made {
			t.Fatalf("second put: %v %v", made, err)
		}
	})

	// @spec STORE-SNAP-007
	t.Run("a body that fails creates nothing", func(t *testing.T) {
		s := fresh(t)
		boom := errors.New("the source failed")
		for _, size := range []int64{1 << 20, LargeBody} {
			key := fmt.Sprintf("cut-%d", size)
			_, err := s.PutIfAbsent(ctx, key, &Failing{Pattern: Pattern{N: size}, Err: boom}, "")
			if err == nil {
				t.Fatalf("size %d: no error", size)
			}
			if _, err := s.Head(ctx, key); !errors.Is(err, snapshot.ErrNotFound) {
				t.Fatalf("size %d: Head: %v", size, err)
			}
		}
	})

	// @spec STORE-SNAP-008, STORE-SNAP-009, STORE-SNAP-010
	t.Run("the pointer is replaced only if unchanged", func(t *testing.T) {
		s := fresh(t)
		if err := s.PutPointer(ctx, []byte("one"), "\"never-written\""); !errors.Is(err, snapshot.ErrConflict) {
			t.Fatalf("with a tag, none there: %v", err)
		}
		if err := s.PutPointer(ctx, []byte("one"), ""); err != nil {
			t.Fatalf("create: %v", err)
		}
		if err := s.PutPointer(ctx, []byte("again"), ""); !errors.Is(err, snapshot.ErrConflict) {
			t.Fatalf("create over one: %v", err)
		}
		first, err := s.Head(ctx, snapshot.PointerKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.PutPointer(ctx, []byte("two"), first.ETag); err != nil {
			t.Fatalf("replace: %v", err)
		}
		if err := s.PutPointer(ctx, []byte("three"), first.ETag); !errors.Is(err, snapshot.ErrConflict) {
			t.Fatalf("replace with a stale tag: %v", err)
		}
		if body, _ := read(t, s, snapshot.PointerKey); string(body) != "two" {
			t.Fatalf("pointer %q", body)
		}
		if err := s.Delete(ctx, snapshot.PointerKey); err != nil {
			t.Fatal(err)
		}
		if err := s.PutPointer(ctx, []byte("four"), first.ETag); !errors.Is(err, snapshot.ErrConflict) {
			t.Fatalf("replace one that was removed: %v", err)
		}
	})

	// @spec STORE-SNAP-008
	t.Run("one of two replacers of the pointer wins", func(t *testing.T) {
		s := fresh(t)
		if err := s.PutPointer(ctx, []byte("zero"), ""); err != nil {
			t.Fatal(err)
		}
		o, err := s.Head(ctx, snapshot.PointerKey)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		won := 0
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if s.PutPointer(ctx, []byte(fmt.Sprintf("writer %d", i)), o.ETag) == nil {
					mu.Lock()
					won++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if won != 1 {
			t.Fatalf("%d replacers won", won)
		}
	})

	// @spec STORE-SNAP-011
	t.Run("a listing covers every page, in key order", func(t *testing.T) {
		s := fresh(t)
		const n = 1005
		var wg sync.WaitGroup
		sem := make(chan struct{}, 16)
		for i := 0; i < n; i++ {
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				put(t, s, fmt.Sprintf("many/%05d", i), "x")
			}()
		}
		put(t, s, "other/one", "y")
		wg.Wait()
		got, err := s.List(ctx, "many/")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != n {
			t.Fatalf("%d objects", len(got))
		}
		for i, o := range got {
			if o.Key != fmt.Sprintf("many/%05d", i) || o.Size != 1 || o.ETag == "" || o.Modified.IsZero() {
				t.Fatalf("object %d: %+v", i, o)
			}
		}
		if none, err := s.List(ctx, "absent/"); err != nil || len(none) != 0 {
			t.Fatalf("List absent: %v %v", none, err)
		}
	})

	// @spec STORE-SNAP-012
	t.Run("an object is deleted, and an absent one is not an error", func(t *testing.T) {
		s := fresh(t)
		put(t, s, "gone", "x")
		if err := s.Delete(ctx, "gone"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Head(ctx, "gone"); !errors.Is(err, snapshot.ErrNotFound) {
			t.Fatalf("Head: %v", err)
		}
		if err := s.Delete(ctx, "gone"); err != nil {
			t.Fatalf("second delete: %v", err)
		}
		if !put(t, s, "gone", "again") {
			t.Fatal("a deleted key was not free")
		}
	})

	// @spec STORE-PROBE-001, STORE-PROBE-003
	t.Run("the probe passes a sound store and leaves nothing", func(t *testing.T) {
		s := fresh(t)
		if err := s.Probe(ctx); err != nil {
			t.Fatal(err)
		}
		left, err := s.List(ctx, "probe/")
		if err != nil || len(left) != 0 {
			t.Fatalf("left %v %v", left, err)
		}
	})

}
