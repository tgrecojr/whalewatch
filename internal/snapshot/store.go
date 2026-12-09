// Package snapshot is database distribution's node sync, and what the node sync
// and the updater share: the manifest, the signatures, and the checks of a
// database.
package snapshot

import (
	"context"
	"errors"
	"io"
	"time"
)

// Database names.
const (
	Grype     = "grype"
	Trivy     = "trivy"
	TrivyJava = "trivy-java"
)

// Names are the databases of a snapshot, in order.
func Names() []string { return []string{Grype, Trivy, TrivyJava} }

// Store errors.
var (
	ErrNotFound = errors.New("no such object")
	ErrConflict = errors.New("the pointer changed")
	// ErrConditionsIgnored is what a store's probe returns when the store accepts a
	// conditional write but does not enforce its condition.
	ErrConditionsIgnored = errors.New("the store does not enforce conditional writes")
)

// Object describes an object in the store.
type Object struct {
	Key      string
	Size     int64
	SHA256   string // hexadecimal, "" when the store has none
	ETag     string
	Modified time.Time
}

// Reader is the part of the store the node sync reads.
type Reader interface {
	Get(ctx context.Context, key string) (io.ReadCloser, Object, error)
}

// Store keys.
const PointerKey = "current.json"

// DatabaseKey is where a database's archive is kept.
func DatabaseKey(name, sha256 string) string { return "databases/" + name + "/" + sha256 + ".tar.zst" }

// ManifestKey is where a snapshot's manifest is kept.
func ManifestKey(id string) string { return "snapshots/" + id + "/manifest.json" }

// SignatureKey is where a manifest's signature is kept.
func SignatureKey(id string) string { return "snapshots/" + id + "/manifest.json.sig" }
