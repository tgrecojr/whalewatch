package snapshot_test

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/snapshottest"
)

// wellFormed is a manifest of the right shape that names archives no one made:
// the check of a pointer and its manifest reads nothing but what it is given.
func wellFormed(keyID string) snapshot.Manifest {
	at := snapshottest.Start
	m := snapshot.Manifest{PublishedAt: at, Sequence: at.Unix(), KeyID: keyID, Tools: snapshot.Tools{Grype: "0.1.0", Trivy: "0.2.0"}}
	for i, name := range snapshot.Names() {
		d := snapshot.Database{
			Name: name, SHA256: strings.Repeat(string(rune('a'+i)), 64), Size: 10, UnpackedSize: 20,
			Built: at.Add(-time.Hour), Schema: "1",
		}
		for _, path := range snapshot.Files(name) {
			d.Files = append(d.Files, snapshot.File{Path: path, Size: 10, SHA256: strings.Repeat("0", 64)})
		}
		m.Databases = append(m.Databases, d)
	}
	return m
}

// signedBy is the pointer, the manifest, and the signature an updater holding key
// would publish for m.
func signedBy(t *testing.T, key snapshottest.Key, m snapshot.Manifest) (pointer, manifest, signature []byte) {
	t.Helper()
	manifest, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	id, err := snapshot.ID(manifest)
	if err != nil {
		t.Fatal(err)
	}
	pointer, err = json.Marshal(snapshot.NewPointer(key.Private, key.ID, id, m.Sequence, snapshottest.Sum(manifest)))
	if err != nil {
		t.Fatal(err)
	}
	return pointer, manifest, snapshot.SignManifest(key.Private, manifest)
}

func keysOf(keys ...snapshottest.Key) snapshot.PublicKeys {
	out := snapshot.PublicKeys{}
	for _, k := range keys {
		out[k.ID] = k.Public
	}
	return out
}

// The check of a pointer and its manifest is one function of what it is given,
// and gives each reason it can for what is wrong.
//
// @spec DIST-TEST-010, DIST-SYNC-002, DIST-SYNC-003, DIST-SYNC-004, DIST-SYNC-005, DIST-SNAP-011
func TestTheCheckOfAPointerAndItsManifest(t *testing.T) {
	key, other := snapshottest.NewKey(t, "key-1"), snapshottest.NewKey(t, "key-2")
	keys := keysOf(key)
	now := snapshottest.Start
	base := wellFormed(key.ID)
	floor := base.Sequence - 1

	t.Run("what the updater published is trusted", func(t *testing.T) {
		pointer, manifest, signature := signedBy(t, key, base)
		m, rejection := snapshot.Check(pointer, manifest, signature, keys, floor, now)
		if rejection != nil || m.Sequence != base.Sequence || len(m.Databases) != 3 {
			t.Fatalf("manifest %+v, rejection %+v", m, rejection)
		}
	})

	type parts struct{ pointer, manifest, signature []byte }
	cases := []struct {
		name     string
		reason   string
		database string
		floor    int64
		make     func(t *testing.T) parts
	}{
		{"a pointer that is not JSON", "SIGNATURE_INVALID", "", floor, func(t *testing.T) parts {
			_, m, s := signedBy(t, key, base)
			return parts{[]byte("{"), m, s}
		}},
		{"a pointer changed after it was signed", "SIGNATURE_INVALID", "", floor, func(t *testing.T) parts {
			p, m, s := signedBy(t, key, base)
			var decoded snapshot.Pointer
			_ = json.Unmarshal(p, &decoded)
			decoded.Sequence++
			p, _ = json.Marshal(decoded)
			return parts{p, m, s}
		}},
		{"a pointer signed by a key that is not listed", "KEY_UNKNOWN", "", floor, func(t *testing.T) parts {
			p, m, s := signedBy(t, other, func() snapshot.Manifest { m := base; m.KeyID = other.ID; return m }())
			return parts{p, m, s}
		}},
		{"a pointer whose ID is not an ID", "CHECKSUM_MISMATCH", "", floor, func(t *testing.T) parts {
			_, m, s := signedBy(t, key, base)
			p, _ := json.Marshal(snapshot.NewPointer(key.Private, key.ID, "../../etc", base.Sequence, snapshottest.Sum(m)))
			return parts{p, m, s}
		}},
		{"a sequence at the floor", "SNAPSHOT_NOT_NEWER", "", base.Sequence, func(t *testing.T) parts {
			p, m, s := signedBy(t, key, base)
			return parts{p, m, s}
		}},
		{"a sequence below the floor", "SNAPSHOT_NOT_NEWER", "", base.Sequence + 50, func(t *testing.T) parts {
			p, m, s := signedBy(t, key, base)
			return parts{p, m, s}
		}},
		{"a manifest that is not the one the pointer names", "CHECKSUM_MISMATCH", "", floor, func(t *testing.T) parts {
			p, _, _ := signedBy(t, key, base)
			changed := base
			changed.Tools.Grype = "9.9.9"
			_, m, s := signedBy(t, key, changed)
			return parts{p, m, s}
		}},
		{"a pointer whose sequence is not the manifest's", "CHECKSUM_MISMATCH", "", floor, func(t *testing.T) parts {
			_, m, s := signedBy(t, key, base)
			id, _ := snapshot.ID(m)
			p, _ := json.Marshal(snapshot.NewPointer(key.Private, key.ID, id, base.Sequence+1, snapshottest.Sum(m)))
			return parts{p, m, s}
		}},
		{"a manifest with no signature", "SIGNATURE_INVALID", "", floor, func(t *testing.T) parts {
			p, m, _ := signedBy(t, key, base)
			return parts{p, m, nil}
		}},
		{"a manifest signed over other bytes", "SIGNATURE_INVALID", "", floor, func(t *testing.T) parts {
			p, m, _ := signedBy(t, key, base)
			return parts{p, m, snapshot.SignManifest(key.Private, append([]byte("x"), m...))}
		}},
		{"a manifest that names a key that is not listed", "KEY_UNKNOWN", "", floor, func(t *testing.T) parts {
			changed := base
			changed.KeyID = other.ID
			manifest, _ := changed.Encode()
			id, _ := snapshot.ID(manifest)
			p, _ := json.Marshal(snapshot.NewPointer(key.Private, key.ID, id, changed.Sequence, snapshottest.Sum(manifest)))
			return parts{p, manifest, snapshot.SignManifest(other.Private, manifest)}
		}},
		{"a signed manifest that is not well formed", "MANIFEST_INVALID", "", floor, func(t *testing.T) parts {
			changed := base
			changed.Databases = changed.Databases[:2]
			p, m, s := signedBy(t, key, changed)
			return parts{p, m, s}
		}},
		{"a publication time in the future", "SNAPSHOT_FROM_FUTURE", "", floor, func(t *testing.T) parts {
			changed := base
			changed.PublishedAt = now.Add(6 * time.Minute)
			p, m, s := signedBy(t, key, changed)
			return parts{p, m, s}
		}},
		{"a build time in the future", "SNAPSHOT_FROM_FUTURE", "trivy", floor, func(t *testing.T) parts {
			changed := base
			changed.Databases = append([]snapshot.Database(nil), base.Databases...)
			changed.Databases[1].Built = now.Add(6 * time.Minute)
			p, m, s := signedBy(t, key, changed)
			return parts{p, m, s}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := c.make(t)
			m, rejection := snapshot.Check(in.pointer, in.manifest, in.signature, keys, c.floor, now)
			if rejection == nil {
				t.Fatalf("trusted: %+v", m)
			}
			if string(rejection.Reason) != c.reason || rejection.Database != c.database {
				t.Fatalf("rejection %+v, want %s for %q", rejection, c.reason, c.database)
			}
			if len(m.Databases) != 0 {
				t.Error("a rejected manifest was returned")
			}
		})
	}

	t.Run("the updater's check leaves out the floor and the clock, and nothing else", func(t *testing.T) {
		old := base
		old.PublishedAt = now.Add(time.Hour)
		old.Sequence = old.PublishedAt.Unix()
		pointer, manifest, signature := signedBy(t, key, old)
		if _, rejection := snapshot.CheckAuthentic(pointer, manifest, signature, keys); rejection != nil {
			t.Fatalf("rejection %+v", rejection)
		}
		if _, rejection := snapshot.CheckAuthentic(pointer, manifest, nil, keys); rejection == nil || rejection.Reason != "SIGNATURE_INVALID" {
			t.Fatalf("an unsigned manifest: %+v", rejection)
		}
		if _, rejection := snapshot.CheckAuthentic(pointer, manifest, signature, keysOf(other)); rejection == nil || rejection.Reason != "KEY_UNKNOWN" {
			t.Fatalf("an unlisted key: %+v", rejection)
		}
	})
}

// A manifest is well formed only with the shape every later step relies on.
//
// @spec DIST-SNAP-011
func TestAManifestIsWellFormedOnlyWithItsWholeShape(t *testing.T) {
	if err := wellFormed("key-1").Validate(); err != nil {
		t.Fatalf("the base manifest: %v", err)
	}
	t.Run("a sequence a day ahead of the publication time is the most allowed", func(t *testing.T) {
		m := wellFormed("key-1")
		m.Sequence = m.PublishedAt.Unix() + 86400
		if err := m.Validate(); err != nil {
			t.Fatal(err)
		}
	})
	for name, mutate := range map[string]func(m *snapshot.Manifest){
		"no publication time":                func(m *snapshot.Manifest) { m.PublishedAt = time.Time{} },
		"no key ID":                          func(m *snapshot.Manifest) { m.KeyID = "" },
		"a sequence of zero":                 func(m *snapshot.Manifest) { m.Sequence = 0 },
		"a negative sequence":                func(m *snapshot.Manifest) { m.Sequence = -5 },
		"a sequence more than a day ahead":   func(m *snapshot.Manifest) { m.Sequence = m.PublishedAt.Unix() + 86401 },
		"the largest sequence there is":      func(m *snapshot.Manifest) { m.Sequence = math.MaxInt64 },
		"a database missing":                 func(m *snapshot.Manifest) { m.Databases = m.Databases[:2] },
		"a database twice":                   func(m *snapshot.Manifest) { m.Databases[2] = m.Databases[0] },
		"a fourth database":                  func(m *snapshot.Manifest) { m.Databases = append(m.Databases, m.Databases[0]) },
		"a database of another name":         func(m *snapshot.Manifest) { m.Databases[0].Name = "other" },
		"no build time":                      func(m *snapshot.Manifest) { m.Databases[0].Built = time.Time{} },
		"no schema":                          func(m *snapshot.Manifest) { m.Databases[1].Schema = "" },
		"an archive digest that is short":    func(m *snapshot.Manifest) { m.Databases[0].SHA256 = "abc" },
		"an archive digest in upper case":    func(m *snapshot.Manifest) { m.Databases[0].SHA256 = strings.Repeat("A", 64) },
		"an archive digest that is a path":   func(m *snapshot.Manifest) { m.Databases[0].SHA256 = "../" + strings.Repeat("a", 61) },
		"a negative size":                    func(m *snapshot.Manifest) { m.Databases[0].Size = -1 },
		"a negative unpacked size":           func(m *snapshot.Manifest) { m.Databases[0].UnpackedSize = -1 },
		"a file missing":                     func(m *snapshot.Manifest) { m.Databases[0].Files = m.Databases[0].Files[:1] },
		"a file the database does not have":  func(m *snapshot.Manifest) { m.Databases[0].Files[0].Path = "grype/6/other" },
		"a file path that climbs":            func(m *snapshot.Manifest) { m.Databases[0].Files[0].Path = "../x" },
		"an absolute file path":              func(m *snapshot.Manifest) { m.Databases[0].Files[0].Path = "/etc/passwd" },
		"a file twice":                       func(m *snapshot.Manifest) { m.Databases[0].Files[1] = m.Databases[0].Files[0] },
		"a file with a negative size":        func(m *snapshot.Manifest) { m.Databases[0].Files[0].Size = -1 },
		"a file digest that is not a digest": func(m *snapshot.Manifest) { m.Databases[0].Files[0].SHA256 = "zz" },
	} {
		t.Run(name, func(t *testing.T) {
			m := wellFormed("key-1")
			mutate(&m)
			if err := m.Validate(); err == nil {
				t.Fatal("the manifest is taken as well formed")
			}
		})
	}
}

// A signed manifest that is not well formed is rejected by a node before
// anything is fetched, whatever it names.
//
// @spec DIST-SNAP-011, DIST-SYNC-002, DIST-TEST-003
func TestANodeRejectsASignedManifestThatIsNotWellFormed(t *testing.T) {
	for name, mutate := range map[string]func(m *snapshot.Manifest){
		"a path with .. that the manifest itself names": func(m *snapshot.Manifest) { m.Databases[1].Files[0].Path = "../x" },
		"a database left out":                           func(m *snapshot.Manifest) { m.Databases = m.Databases[:2] },
		"a sequence far ahead of its time":              func(m *snapshot.Manifest) { m.Sequence = math.MaxInt64 - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			w, n := coldNode(t)
			w.Forge(snapshottest.Forgery{Mutate: mutate})
			w.Store.ResetCounts()
			tick(t, n)
			rejectedWith(t, n, "MANIFEST_INVALID")
			if w.Store.ArchiveGets() != 0 {
				t.Errorf("%d archives were fetched", w.Store.ArchiveGets())
			}
		})
	}
	t.Run("the floor is not raised by a sequence a node refuses", func(t *testing.T) {
		w, n, first := synced(t, snapshottest.NodeOptions{})
		genuine := w.Store.Raw(snapshot.PointerKey)
		w.Forge(snapshottest.Forgery{Mutate: func(m *snapshot.Manifest) { m.Sequence = math.MaxInt64 - 1 }})
		tick(t, n)
		if n.Current() != first {
			t.Fatalf("current %q", n.Current())
		}
		// With the pointer put right, the node still follows what is published.
		w.Store.Set(snapshot.PointerKey, genuine)
		next := publishNext(t, w)
		tick(t, n)
		if n.Current() != next {
			t.Fatalf("current %q, want %s; rejections %v", n.Current(), next, nodeReasons(t, n))
		}
	})
}
