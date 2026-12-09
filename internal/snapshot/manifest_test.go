package snapshot_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/snapshottest"
)

func sampleManifest() snapshot.Manifest {
	return snapshot.Manifest{
		PublishedAt: time.Date(2026, 12, 9, 8, 15, 0, 0, time.UTC),
		Sequence:    1796804100,
		KeyID:       "key-1",
		Tools:       snapshot.Tools{Grype: "0.122.1", Trivy: "0.77.0"},
		Databases: []snapshot.Database{{
			Name: "grype", SHA256: strings.Repeat("a", 64), Size: 100, UnpackedSize: 300,
			Built: time.Date(2026, 12, 9, 6, 24, 53, 0, time.UTC), Schema: "6.1.10",
			Files: []snapshot.File{{Path: "grype/6/vulnerability.db", Size: 290, SHA256: strings.Repeat("b", 64)}},
		}},
	}
}

// A snapshot's ID is its publication time and the first eight digits of the
// manifest file's digest, and the manifest does not state it.
//
// @spec DIST-SNAP-002
func TestTheIDIsDerivedFromTheManifest(t *testing.T) {
	raw, err := sampleManifest().Encode()
	if err != nil {
		t.Fatal(err)
	}
	id, err := snapshot.ID(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := "20261209T081500Z-" + snapshottest.Sum(raw)[:8]
	if id != want {
		t.Fatalf("ID %q, want %q", id, want)
	}
	if !regexp.MustCompile(`^\d{8}T\d{6}Z-[0-9a-f]{8}$`).MatchString(id) {
		t.Fatalf("ID %q has the wrong shape", id)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["id"]; ok {
		t.Fatal("the manifest states its own ID")
	}
	other := sampleManifest()
	other.Sequence++
	raw2, _ := other.Encode()                   //nolint:errcheck // encoding a literal
	if id2, _ := snapshot.ID(raw2); id2 == id { //nolint:errcheck // the same literal decodes
		t.Fatal("two manifests share an ID")
	}
}

// @spec DIST-SNAP-004
func TestWhatAManifestStates(t *testing.T) {
	raw, err := sampleManifest().Encode()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"published_at", "sequence", "key_id", "tools", "databases"} {
		if _, ok := doc[key]; !ok {
			t.Errorf("the manifest has no %q", key)
		}
	}
	db := doc["databases"].([]any)[0].(map[string]any)
	for _, key := range []string{"name", "sha256", "size", "unpacked_size", "built", "schema", "files"} {
		if _, ok := db[key]; !ok {
			t.Errorf("a database has no %q", key)
		}
	}
	file := db["files"].([]any)[0].(map[string]any)
	for _, key := range []string{"path", "size", "sha256"} {
		if _, ok := file[key]; !ok {
			t.Errorf("a file has no %q", key)
		}
	}
	tools := doc["tools"].(map[string]any)
	if tools["grype"] != "0.122.1" || tools["trivy"] != "0.77.0" {
		t.Errorf("tools %v", tools)
	}
	back, err := snapshot.DecodeManifest(raw)
	if err != nil || back.Sequence != 1796804100 || back.Databases[0].Files[0].Path != "grype/6/vulnerability.db" {
		t.Fatalf("decoded %+v, %v", back, err)
	}
	if _, err := snapshot.DecodeManifest([]byte("{")); err == nil {
		t.Fatal("decoded a broken manifest")
	}
}

// A manifest's signature covers its exact bytes, and a verifier checks the bytes it
// fetched.
//
// @spec DIST-SNAP-006
func TestManifestSignature(t *testing.T) {
	key := snapshottest.NewKey(t, "key-1")
	keys := snapshot.PublicKeys{"key-1": key.Public}
	raw, err := sampleManifest().Encode()
	if err != nil {
		t.Fatal(err)
	}
	sig := snapshot.SignManifest(key.Private, raw)
	if err := keys.VerifyManifest("key-1", raw, sig); err != nil {
		t.Fatalf("a good signature: %v", err)
	}
	if !ed25519.Verify(key.Public, raw, sig) {
		t.Fatal("the signature is not Ed25519 over the manifest's bytes")
	}
	reencoded := bytes.ReplaceAll(raw, []byte(`{`), []byte("{ "))
	for name, data := range map[string][]byte{
		"a changed byte":   append(bytes.Clone(raw[:len(raw)-1]), 'X'),
		"a trailing byte":  append(bytes.Clone(raw), '\n'),
		"other whitespace": reencoded,
	} {
		if err := keys.VerifyManifest("key-1", data, sig); !errors.Is(err, snapshot.ErrSignatureInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := keys.VerifyManifest("key-2", raw, sig); !errors.Is(err, snapshot.ErrKeyUnknown) {
		t.Errorf("an unknown key: %v", err)
	}
	other := snapshottest.NewKey(t, "key-1")
	if err := (snapshot.PublicKeys{"key-1": other.Public}).VerifyManifest("key-1", raw, sig); !errors.Is(err, snapshot.ErrSignatureInvalid) {
		t.Errorf("another key's public half: %v", err)
	}
}

// The pointer's signature covers a fixed encoding of its id, sequence, and the
// manifest's digest.
//
// @spec DIST-SNAP-007
func TestPointerSignature(t *testing.T) {
	key := snapshottest.NewKey(t, "key-1")
	keys := snapshot.PublicKeys{"key-1": key.Public}
	sha := strings.Repeat("c", 64)
	p := snapshot.NewPointer(key.Private, "key-1", "20261209T081500Z-3f9a1c2b", 1796804100, sha)
	if p.ID != "20261209T081500Z-3f9a1c2b" || p.Sequence != 1796804100 || p.ManifestSHA256 != sha || p.KeyID != "key-1" || p.Signature == "" {
		t.Fatalf("pointer %+v", p)
	}
	wantMessage := "whalewatch-pointer-v1\n20261209T081500Z-3f9a1c2b\n1796804100\n" + sha + "\n"
	if string(p.Message()) != wantMessage {
		t.Fatalf("message %q, want %q", p.Message(), wantMessage)
	}
	if err := keys.VerifyPointer(p); err != nil {
		t.Fatalf("a good pointer: %v", err)
	}
	for name, change := range map[string]func(*snapshot.Pointer){
		"id":       func(p *snapshot.Pointer) { p.ID = "20261209T081500Z-00000000" },
		"sequence": func(p *snapshot.Pointer) { p.Sequence++ },
		"digest":   func(p *snapshot.Pointer) { p.ManifestSHA256 = strings.Repeat("d", 64) },
	} {
		forged := p
		change(&forged)
		if err := keys.VerifyPointer(forged); !errors.Is(err, snapshot.ErrSignatureInvalid) {
			t.Errorf("a changed %s: %v", name, err)
		}
	}
	unknown := p
	unknown.KeyID = "key-2"
	if err := keys.VerifyPointer(unknown); !errors.Is(err, snapshot.ErrKeyUnknown) {
		t.Errorf("an unknown key: %v", err)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"id", "sequence", "manifest_sha256", "key_id", "signature"} {
		if _, ok := doc[field]; !ok {
			t.Errorf("the pointer has no %q", field)
		}
	}
}

// Key files: the public list has a key ID and a key on each line; the private key
// is a base64 Ed25519 seed.
//
// @spec DIST-CFG-002
func TestKeyFiles(t *testing.T) {
	a, b := snapshottest.NewKey(t, "key-1"), snapshottest.NewKey(t, "key-2")
	keys, err := snapshot.ParsePublicKeys(snapshottest.PublicFile(a, b))
	if err != nil || len(keys) != 2 || !keys["key-1"].Equal(a.Public) || !keys["key-2"].Equal(b.Public) {
		t.Fatalf("keys %v, %v", keys, err)
	}
	for name, data := range map[string]string{
		"a line without a key":     "key-1\n",
		"a key that is not base64": "key-1 !!!\n",
		"a key of the wrong size":  "key-1 AAAA\n",
		"nothing":                  "",
	} {
		if _, err := snapshot.ParsePublicKeys([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	private, err := snapshot.ParsePrivateKey(snapshottest.PrivateFile(a))
	if err != nil || !private.Public().(ed25519.PublicKey).Equal(a.Public) {
		t.Fatalf("private key: %v", err)
	}
	for name, data := range map[string]string{"not base64": "!!!", "too short": "AAAA", "empty": ""} {
		if _, err := snapshot.ParsePrivateKey([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
