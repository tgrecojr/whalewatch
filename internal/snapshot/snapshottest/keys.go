package snapshottest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

// Key is a signing key with its ID.
type Key struct {
	ID      string
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
}

// NewKey makes a key.
func NewKey(t testing.TB, id string) Key {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Key{ID: id, Private: private, Public: public}
}

// PublicFile is the node's list of public keys, in its file format.
func PublicFile(keys ...Key) []byte {
	var out []byte
	for _, k := range keys {
		out = append(out, []byte(k.ID+" "+base64.StdEncoding.EncodeToString(k.Public)+"\n")...)
	}
	return out
}

// PrivateFile is a key's private file, in its file format.
func PrivateFile(k Key) []byte {
	return []byte(base64.StdEncoding.EncodeToString(k.Private.Seed()) + "\n")
}
