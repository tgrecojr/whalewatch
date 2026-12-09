package snapshot

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// File is one file of a database.
type File struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Database is one database of a snapshot.
type Database struct {
	Name         string    `json:"name"`
	SHA256       string    `json:"sha256"`
	Size         int64     `json:"size"`
	UnpackedSize int64     `json:"unpacked_size"`
	Built        time.Time `json:"built"`
	Schema       string    `json:"schema"`
	Files        []File    `json:"files"`
}

// Tools are the versions of the tools that fetched the databases.
type Tools struct {
	Grype string `json:"grype"`
	Trivy string `json:"trivy"`
}

// Manifest names everything a node needs to verify a snapshot. It does not state
// its own ID.
type Manifest struct {
	PublishedAt time.Time  `json:"published_at"`
	Sequence    int64      `json:"sequence"`
	KeyID       string     `json:"key_id"`
	Tools       Tools      `json:"tools"`
	Databases   []Database `json:"databases"`
}

// Encode is the manifest's JSON. Its bytes are what is signed and what a node keeps.
func (m Manifest) Encode() ([]byte, error) {
	m.PublishedAt = m.PublishedAt.UTC()
	for i := range m.Databases {
		m.Databases[i].Built = m.Databases[i].Built.UTC()
	}
	return json.MarshalIndent(m, "", "  ")
}

// DecodeManifest reads a manifest.
func DecodeManifest(data []byte) (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return Manifest{}, fmt.Errorf("the manifest is not valid: %w", err)
	}
	return m, nil
}

// ID derives a snapshot's ID from the bytes of its manifest: its publication time
// and the first eight digits of the manifest's SHA-256.
//
// @spec DIST-SNAP-002
func ID(manifest []byte) (string, error) {
	m, err := DecodeManifest(manifest)
	if err != nil {
		return "", err
	}
	if m.PublishedAt.IsZero() {
		return "", errors.New("the manifest has no publication time")
	}
	sum := sha256.Sum256(manifest)
	return m.PublishedAt.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(sum[:])[:8], nil
}

// Pointer is current.json.
type Pointer struct {
	ID             string `json:"id"`
	Sequence       int64  `json:"sequence"`
	ManifestSHA256 string `json:"manifest_sha256"`
	KeyID          string `json:"key_id"`
	Signature      string `json:"signature"`
}

// Message is the bytes the pointer's signature covers.
//
// @spec DIST-SNAP-007
func (p Pointer) Message() []byte {
	return []byte("whalewatch-pointer-v1\n" + p.ID + "\n" + strconv.FormatInt(p.Sequence, 10) + "\n" + p.ManifestSHA256 + "\n")
}

// NewPointer signs a pointer.
func NewPointer(key ed25519.PrivateKey, keyID, id string, sequence int64, manifestSHA256 string) Pointer {
	p := Pointer{ID: id, Sequence: sequence, ManifestSHA256: manifestSHA256, KeyID: keyID}
	p.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, p.Message()))
	return p
}

// SignManifest signs the manifest file's bytes.
//
// @spec DIST-SNAP-006
func SignManifest(key ed25519.PrivateKey, manifest []byte) []byte {
	return ed25519.Sign(key, manifest)
}

// Signature and key errors.
var (
	ErrKeyUnknown       = errors.New("the key is not in the list")
	ErrSignatureInvalid = errors.New("the signature does not verify")
)

// PublicKeys are the keys a node trusts, by key ID.
type PublicKeys map[string]ed25519.PublicKey

// ParsePublicKeys reads lines of a key ID and a base64 public key.
func ParsePublicKeys(data []byte) (PublicKeys, error) {
	keys := PublicKeys{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, encoded, ok := strings.Cut(line, " ")
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if !ok || id == "" || err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("a line of the public keys is not a key ID and an Ed25519 public key")
		}
		keys[id] = ed25519.PublicKey(raw)
	}
	if len(keys) == 0 {
		return nil, errors.New("there are no public keys")
	}
	return keys, scanner.Err()
}

// ParsePrivateKey reads a base64 Ed25519 seed.
func ParsePrivateKey(data []byte) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(raw) != ed25519.SeedSize {
		return nil, errors.New("the private key is not a base64 Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

func (k PublicKeys) verify(keyID string, message, signature []byte) error {
	key, ok := k[keyID]
	if !ok {
		return ErrKeyUnknown
	}
	if !ed25519.Verify(key, message, signature) {
		return ErrSignatureInvalid
	}
	return nil
}

// VerifyManifest checks a manifest's signature.
func (k PublicKeys) VerifyManifest(keyID string, manifest, signature []byte) error {
	return k.verify(keyID, manifest, signature)
}

// VerifyPointer checks a pointer's signature.
func (k PublicKeys) VerifyPointer(p Pointer) error {
	signature, err := base64.StdEncoding.DecodeString(p.Signature)
	if err != nil {
		return ErrSignatureInvalid
	}
	return k.verify(p.KeyID, p.Message(), signature)
}
