package updater_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/snapshottest"
	"github.com/tgrecojr/whalewatch/internal/snapshot/updater"
)

// A run builds on the store's current snapshot only when it is what a trusted key
// signed. Anything else is logged as rejected and the run writes nothing, so that
// nothing a writer of the bucket put there is carried into a snapshot the updater
// signs.
//
// @spec DIST-UPD-031, DIST-SEC-007, DIST-UPD-001, DIST-TEST-001, OBS-DATA-003
func TestARunRefusesACurrentSnapshotItCannotTrust(t *testing.T) {
	stranger := snapshottest.Key{}
	cases := []struct {
		name   string
		reason string
		damage func(t *testing.T, w *snapshottest.World)
	}{
		{"a pointer changed after it was signed", "SIGNATURE_INVALID", func(t *testing.T, w *snapshottest.World) {
			p := w.Pointer()
			p.Sequence += 5
			data, _ := json.Marshal(p)
			w.Store.Set(snapshot.PointerKey, data)
		}},
		{"a pointer that is not a pointer", "SIGNATURE_INVALID", func(t *testing.T, w *snapshottest.World) {
			w.Store.Set(snapshot.PointerKey, []byte("not json"))
		}},
		{"a manifest with no valid signature", "SIGNATURE_INVALID", func(t *testing.T, w *snapshottest.World) {
			w.Forge(snapshottest.Forgery{BadSignature: true})
		}},
		{"a manifest whose signature was removed", "SIGNATURE_INVALID", func(t *testing.T, w *snapshottest.World) {
			w.Store.Set(snapshot.SignatureKey(w.Pointer().ID), nil)
		}},
		{"a snapshot signed by a key the updater does not trust", "KEY_UNKNOWN", func(t *testing.T, w *snapshottest.World) {
			w.Forge(snapshottest.Forgery{Key: &stranger})
		}},
		{"a manifest changed after it was signed", "CHECKSUM_MISMATCH", func(t *testing.T, w *snapshottest.World) {
			key := snapshot.ManifestKey(w.Pointer().ID)
			w.Store.Set(key, bytes.Replace(w.Store.Raw(key), []byte(`"grype"`), []byte(`"gripe"`), 1))
		}},
		{"a signed manifest that is not well formed", "MANIFEST_INVALID", func(t *testing.T, w *snapshottest.World) {
			w.Forge(snapshottest.Forgery{Mutate: func(m *snapshot.Manifest) { m.Databases[0].Files[0].Path = "../x" }})
		}},
		{"a signed manifest with a sequence no later one could pass", "MANIFEST_INVALID", func(t *testing.T, w *snapshottest.World) {
			w.Forge(snapshottest.Forgery{Mutate: func(m *snapshot.Manifest) { m.Sequence = math.MaxInt64 }})
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stranger = snapshottest.NewKey(t, "key-9")
			w := snapshottest.NewWorld(t)
			w.Publish()
			w.Clock.Advance(time.Hour)
			w.Up.Publish("trivy", w.Clock.Now().Add(-10*time.Minute))
			c.damage(t, w)
			before := w.Store.Keys("")
			pointer := w.Store.Raw(snapshot.PointerKey)
			w.Store.ResetCounts()
			fetched := len(w.Up.Calls)

			res, err := w.Updater().Run(context.Background())
			if err == nil || res.Published {
				t.Fatalf("result %+v, %v", res, err)
			}
			if len(w.Store.Writes) != 0 || !slices.Equal(w.Store.Keys(""), before) || !bytes.Equal(w.Store.Raw(snapshot.PointerKey), pointer) {
				t.Fatalf("the run wrote %v", w.Store.Writes)
			}
			rejected := w.UpOut.Named(t, "db.snapshot.rejected")
			if len(rejected) != 1 || rejected[0]["reason_code"] != c.reason {
				t.Fatalf("rejections %v, want %s", rejected, c.reason)
			}
			if _, ok := rejected[0]["database"]; ok {
				t.Errorf("the rejection names a database: %v", rejected[0])
			}
			if len(w.Up.Calls) != fetched {
				t.Errorf("the run fetched %v", w.Up.Calls[fetched:])
			}
			noSecrets(t, w)
		})
	}
}

// bigStore serves a body with no end for one key.
type bigStore struct {
	*snapshottest.MemStore
	key  string
	read int64
}

type endless struct{ n *int64 }

func (e endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	*e.n += int64(len(p))
	return len(p), nil
}

func (s *bigStore) Get(ctx context.Context, key string) (io.ReadCloser, snapshot.Object, error) {
	if key == s.key {
		return io.NopCloser(endless{&s.read}), snapshot.Object{Key: key}, nil
	}
	return s.MemStore.Get(ctx, key)
}

// What a run reads of the pointer and the manifest is bounded.
//
// @spec DIST-UPD-001
func TestARunReadsNoMoreThanAManifestCanBe(t *testing.T) {
	for _, key := range []string{snapshot.PointerKey, "manifest"} {
		t.Run(key, func(t *testing.T) {
			w := snapshottest.NewWorld(t)
			w.Publish()
			if key == "manifest" {
				key = snapshot.ManifestKey(w.Pointer().ID)
			}
			store := &bigStore{MemStore: w.Store, key: key}
			u := updater.New(updater.Config{
				Store: store, Fetcher: w.Up, Key: w.Key.Private, KeyID: w.Key.ID, MaxAge: w.MaxAge,
				Scratch: t.TempDir(), Now: w.Clock.Now, Log: w.UpLog,
			})
			if _, err := u.Run(context.Background()); err == nil {
				t.Fatal("the run did not fail")
			}
			if store.read > 2*snapshot.MaxSmallObject {
				t.Fatalf("the run read %d bytes of an object that has no end", store.read)
			}
		})
	}
}

// A current snapshot signed with another key the updater trusts is published
// again under the updater's own, with nothing uploaded but the manifest, so that
// the other key can be taken out of use.
//
// @spec DIST-UPD-032, DIST-UPD-005, DIST-TEST-001
func TestAChangeOfSigningKeyRepublishesTheCurrentSnapshot(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Publish()
	first, _ := w.Manifest()
	old := w.Key

	// With its own key the updater has nothing to do.
	w.Clock.Advance(time.Hour)
	if res := w.Publish(); res.Published {
		t.Fatal("published with nothing new and the same key")
	}

	w.Key, w.UpdaterKeys = snapshottest.NewKey(t, "key-2"), []snapshottest.Key{old}
	w.Store.ResetCounts()
	res := w.Publish()
	if !res.Published {
		t.Fatal("the snapshot was not published again under the new key")
	}
	second, raw := w.Manifest()
	if second.KeyID != "key-2" || second.Sequence <= first.Sequence || w.Pointer().KeyID != "key-2" {
		t.Fatalf("manifest key %s sequence %d after %d, pointer key %s", second.KeyID, second.Sequence, first.Sequence, w.Pointer().KeyID)
	}
	for i, d := range second.Databases {
		if d.SHA256 != first.Databases[i].SHA256 || !d.Built.Equal(first.Databases[i].Built) {
			t.Errorf("%s changed", d.Name)
		}
	}
	for _, key := range w.Store.Writes {
		if strings.HasPrefix(key, "databases/") {
			t.Errorf("an archive was uploaded: %s", key)
		}
	}
	keys := snapshot.PublicKeys{"key-2": w.Key.Public}
	if _, rejection := snapshot.CheckAuthentic(w.Store.Raw(snapshot.PointerKey), raw, w.Store.Raw(snapshot.SignatureKey(res.SnapshotID)), keys); rejection != nil {
		t.Fatalf("the new snapshot does not verify under the new key alone: %+v", rejection)
	}

	// A node that lists both keys follows, without a download.
	w.NodeKeys = []snapshottest.Key{old, w.Key}
	n := w.NewNode(snapshottest.NodeOptions{})
	if err := n.Syncer.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := n.Syncer.Tick(context.Background()); err != nil || n.Current() != res.SnapshotID {
		t.Fatalf("current %q, %v", n.Current(), err)
	}

	// Once it is its own, the updater is quiet again.
	w.Clock.Advance(time.Hour)
	if res := w.Publish(); res.Published {
		t.Fatal("published again with nothing new")
	}
}

// An archive the updater packs declares a window no larger than a node allocates.
//
// @spec DIST-SNAP-012
func TestAnArchiveIsPackedWithABoundedWindow(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Publish()
	m, _ := w.Manifest()
	for _, d := range m.Databases {
		var h zstd.Header
		if err := h.Decode(w.Store.Raw(snapshot.DatabaseKey(d.Name, d.SHA256))); err != nil {
			t.Fatal(err)
		}
		if size := max(h.WindowSize, h.FrameContentSize); size > snapshot.MaxWindow {
			t.Errorf("%s declares a window of %d", d.Name, size)
		}
	}
}

// hungStore blocks an operation until the request is abandoned.
type hungStore struct {
	*snapshottest.MemStore
	hang func(op, key string) bool
}

func (s *hungStore) wait(ctx context.Context, op, key string) error {
	if s.hang(op, key) {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func (s *hungStore) Get(ctx context.Context, key string) (io.ReadCloser, snapshot.Object, error) {
	if err := s.wait(ctx, "get", key); err != nil {
		return nil, snapshot.Object{}, err
	}
	return s.MemStore.Get(ctx, key)
}

func (s *hungStore) PutIfAbsent(ctx context.Context, key string, body io.Reader, sum string) (bool, error) {
	if err := s.wait(ctx, "put", key); err != nil {
		return false, err
	}
	return s.MemStore.PutIfAbsent(ctx, key, body, sum)
}

func (s *hungStore) PutPointer(ctx context.Context, body []byte, ifMatch string) error {
	if err := s.wait(ctx, "pointer", snapshot.PointerKey); err != nil {
		return err
	}
	return s.MemStore.PutPointer(ctx, body, ifMatch)
}

func (s *hungStore) List(ctx context.Context, prefix string) ([]snapshot.Object, error) {
	if err := s.wait(ctx, "list", prefix); err != nil {
		return nil, err
	}
	return s.MemStore.List(ctx, prefix)
}

func (s *hungStore) Probe(ctx context.Context) error {
	if err := s.wait(ctx, "probe", ""); err != nil {
		return err
	}
	return s.MemStore.Probe(ctx)
}

// A request to the store that gets no answer is abandoned, and the run ends as
// one whose store cannot be used.
//
// @spec DIST-UPD-035, DIST-UPD-019, DIST-UPD-033
func TestARequestTheStoreNeverAnswersIsAbandoned(t *testing.T) {
	run := func(t *testing.T, hang func(op, key string) bool) (*snapshottest.World, updater.Result, time.Duration, error) {
		t.Helper()
		w := snapshottest.NewWorld(t)
		u := updater.New(updater.Config{
			Store: &hungStore{MemStore: w.Store, hang: hang}, Fetcher: w.Up, Key: w.Key.Private, KeyID: w.Key.ID,
			MaxAge: w.MaxAge, Scratch: t.TempDir(), Now: w.Clock.Now, Log: w.UpLog,
			CallTimeout: 100 * time.Millisecond, UploadTimeout: 200 * time.Millisecond,
		})
		began := time.Now()
		res, err := u.Run(context.Background())
		return w, res, time.Since(began), err
	}
	for name, hang := range map[string]func(op, key string) bool{
		"the probe":            func(op, key string) bool { return op == "probe" },
		"reading the pointer":  func(op, key string) bool { return op == "get" && key == snapshot.PointerKey },
		"uploading an archive": func(op, key string) bool { return op == "put" && strings.HasPrefix(key, "databases/") },
		"writing the manifest": func(op, key string) bool { return op == "put" && strings.HasSuffix(key, "manifest.json") },
		"writing the pointer":  func(op, key string) bool { return op == "pointer" },
	} {
		t.Run(name, func(t *testing.T) {
			w, res, took, err := run(t, hang)
			if err == nil || res.Published || took > 20*time.Second {
				t.Fatalf("result %+v, %v, after %v", res, err, took)
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("the run ended with %v", err)
			}
			failed := w.UpOut.Named(t, "db.publish.failed")
			if len(failed) != 1 || failed[0]["error_code"] != "STORAGE_UNAVAILABLE" {
				t.Fatalf("publish failures %v", failed)
			}
			if w.Store.Raw(snapshot.PointerKey) != nil {
				t.Error("a pointer was written")
			}
		})
	}
	t.Run("removing what has expired", func(t *testing.T) {
		w, res, took, err := run(t, func(op, key string) bool { return op == "list" })
		if err != nil || !res.Published || took > 20*time.Second {
			t.Fatalf("result %+v, %v, after %v", res, err, took)
		}
		failed := w.UpOut.Named(t, "dependency.failed")
		if len(failed) != 1 || failed[0]["dependency"] != "s3" || failed[0]["error_code"] != "STORAGE_UNAVAILABLE" {
			t.Fatalf("dependency failures %v", failed)
		}
	})
}

// What has expired is removed only when it can be shown to be unused: a manifest
// that cannot be read is kept, and no archive is removed while one is unread; and
// what fails is said.
//
// @spec DIST-UPD-017, DIST-UPD-033, DIST-TEST-001
func TestNothingIsRemovedThatAnUnreadManifestMayName(t *testing.T) {
	setup := func(t *testing.T) (w *snapshottest.World, unnamed string, unreadable string) {
		t.Helper()
		w = snapshottest.NewWorld(t)
		w.Publish()
		unreadable = snapshot.ManifestKey(w.Pointer().ID)
		unnamed = "databases/trivy/" + strings.Repeat("2", 64) + ".tar.zst"
		w.Store.Set(unnamed, []byte("old"))
		w.Store.SetModified(unnamed, w.Clock.Now().Add(-25*time.Hour))
		w.Clock.Advance(30 * time.Hour)
		return w, unnamed, unreadable
	}
	publish := func(t *testing.T, w *snapshottest.World) {
		t.Helper()
		w.Up.Publish("trivy", w.Clock.Now().Add(-10*time.Minute))
		if res := w.Publish(); !res.Published {
			t.Fatal("not published")
		}
	}
	failures := func(t *testing.T, w *snapshottest.World) int {
		t.Helper()
		for _, e := range w.UpOut.Named(t, "dependency.failed") {
			if e["dependency"] != "s3" || e["error_code"] != "STORAGE_UNAVAILABLE" {
				t.Errorf("event %v", e)
			}
		}
		return len(w.UpOut.Named(t, "dependency.failed"))
	}

	t.Run("with every manifest read, the old archive goes", func(t *testing.T) {
		w, unnamed, _ := setup(t)
		publish(t, w)
		if w.Store.Raw(unnamed) != nil || failures(t, w) != 0 {
			t.Fatalf("archive kept: %v, failures %d", w.Store.Raw(unnamed) != nil, failures(t, w))
		}
	})
	t.Run("a manifest that cannot be read", func(t *testing.T) {
		w, unnamed, unreadable := setup(t)
		published := false
		w.Store.Before = func(op, key string) {
			if op == "pointer" {
				published = true
			}
		}
		w.Store.Fail = func(op, key string) error {
			if published && op == "get" && key == unreadable {
				return errors.New("SECRET-S3-TEXT")
			}
			return nil
		}
		publish(t, w)
		w.Store.Fail = nil
		if w.Store.Raw(unreadable) == nil || w.Store.Raw(strings.TrimSuffix(unreadable, "manifest.json")+"manifest.json.sig") == nil {
			t.Fatal("the manifest that could not be read was removed")
		}
		if w.Store.Raw(unnamed) == nil {
			t.Fatal("an archive was removed while a kept manifest was unread")
		}
		old, _ := snapshot.DecodeManifest(w.Store.Raw(unreadable))
		for _, d := range old.Databases {
			if w.Store.Raw(snapshot.DatabaseKey(d.Name, d.SHA256)) == nil {
				t.Errorf("an archive the unread manifest names was removed: %s", d.Name)
			}
		}
		if failures(t, w) != 1 {
			t.Fatalf("%d dependency failures logged, want 1", failures(t, w))
		}
		noSecrets(t, w)
	})
	t.Run("a manifest that does not decode", func(t *testing.T) {
		w, unnamed, _ := setup(t)
		broken := "snapshots/20200101T000000Z-00000000/manifest.json"
		w.Store.Set(broken, []byte("{"))
		w.Store.SetModified(broken, w.Clock.Now().Add(-100*time.Hour))
		publish(t, w)
		if w.Store.Raw(broken) == nil || w.Store.Raw(unnamed) == nil {
			t.Fatalf("undecodable manifest kept: %v, archive kept: %v", w.Store.Raw(broken) != nil, w.Store.Raw(unnamed) != nil)
		}
		if failures(t, w) != 1 {
			t.Fatalf("%d dependency failures logged, want 1", failures(t, w))
		}
	})
	for name, op := range map[string]string{"a listing that fails": "list", "a removal that fails": "delete"} {
		t.Run(name, func(t *testing.T) {
			w, unnamed, _ := setup(t)
			w.Store.Fail = func(o, key string) error {
				if o == op {
					return errors.New("SECRET-S3-TEXT")
				}
				return nil
			}
			publish(t, w)
			if w.Store.Raw(unnamed) == nil {
				t.Fatal("the archive is gone though the store failed")
			}
			if failures(t, w) != 1 {
				t.Fatalf("%d dependency failures logged, want 1", failures(t, w))
			}
			if len(w.UpOut.Named(t, "db.snapshot.published")) != 2 || len(w.UpOut.Named(t, "db.publish.failed")) != 0 {
				t.Error("the run did not end as one that published")
			}
			noSecrets(t, w)
		})
	}
}

// A manifest the updater could not sign in good form is not published.
//
// @spec DIST-UPD-036
func TestAManifestThatIsNotWellFormedIsNotPublished(t *testing.T) {
	w := snapshottest.NewWorld(t)
	w.Publish()
	first := w.Pointer().ID
	// The clock falls back by more than a day, and the snapshot is to be signed
	// again under a new key: a sequence one above the current one would run
	// further ahead of the publication time than a node allows.
	w.Clock.Advance(-48 * time.Hour)
	w.UpdaterKeys, w.Key = []snapshottest.Key{w.Key}, snapshottest.NewKey(t, "key-2")
	w.Store.ResetCounts()
	res, err := w.Updater().Run(context.Background())
	if err == nil || res.Published || w.Pointer().ID != first {
		t.Fatalf("result %+v, %v", res, err)
	}
	if failed := w.UpOut.Named(t, "db.publish.failed"); len(failed) != 1 {
		t.Fatalf("publish failures %v", failed)
	}
	if len(w.Store.Writes) != 0 {
		t.Errorf("the run wrote %v", w.Store.Writes)
	}
}
