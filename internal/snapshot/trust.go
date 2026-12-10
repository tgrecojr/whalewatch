package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

const (
	futureTolerance = 5 * time.Minute
	// MaxSmallObject is the most that is read of a pointer, a manifest, or a
	// signature.
	MaxSmallObject = 4 << 20
)

// Rejection is why a pointer or the manifest it names is not trusted. ID is the
// snapshot's, once the pointer that names it has verified, and Database the
// database the reason is about, when it is about one.
type Rejection struct {
	Reason   logging.ReasonCode
	ID       string
	Database string
}

// snapshotID is the form of an ID that ID derives. A pointer's ID becomes part of
// a store key and of a path on the node.
var snapshotID = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

func signatureReason(err error) logging.ReasonCode {
	if errors.Is(err, ErrKeyUnknown) {
		return logging.ReasonKeyUnknown
	}
	return logging.ReasonSignatureInvalid
}

// CheckPointer decodes a pointer and checks its signature against keys. It is
// the part of Check that can be made before the manifest is read.
//
// @spec DIST-SYNC-002
func CheckPointer(pointer []byte, keys PublicKeys) (Pointer, *Rejection) {
	var p Pointer
	if json.Unmarshal(pointer, &p) != nil {
		return Pointer{}, &Rejection{Reason: logging.ReasonSignatureInvalid}
	}
	if err := keys.VerifyPointer(p); err != nil {
		return Pointer{}, &Rejection{Reason: signatureReason(err)}
	}
	if !snapshotID.MatchString(p.ID) || !isDigest(p.ManifestSHA256) {
		return Pointer{}, &Rejection{Reason: logging.ReasonChecksumMismatch}
	}
	return p, nil
}

// Check decides whether a pointer and the manifest it names are to be trusted:
// both signed by a key of the list, the pointer newer than the floor, the manifest
// the one the pointer names, well formed, and not from the future. It reads
// nothing but its arguments, and what it returns without a rejection is the
// manifest those bytes decode to.
//
// @spec DIST-SYNC-002, DIST-SYNC-003, DIST-SYNC-004, DIST-SYNC-005, DIST-SNAP-011, DIST-TEST-010
func Check(pointer, manifest, signature []byte, keys PublicKeys, floor int64, now time.Time) (Manifest, *Rejection) {
	return check(pointer, manifest, signature, keys, &floor, &now)
}

// CheckAuthentic is Check without the floor and the clock: whether the pointer
// and the manifest are what a holder of a listed key signed. It is what the
// updater requires of the snapshot it builds on, whose age is not its concern.
//
// @spec DIST-UPD-031
func CheckAuthentic(pointer, manifest, signature []byte, keys PublicKeys) (Manifest, *Rejection) {
	return check(pointer, manifest, signature, keys, nil, nil)
}

func check(pointer, manifest, signature []byte, keys PublicKeys, floor *int64, now *time.Time) (Manifest, *Rejection) {
	p, rejection := CheckPointer(pointer, keys)
	if rejection != nil {
		return Manifest{}, rejection
	}
	reject := func(reason logging.ReasonCode, database string) (Manifest, *Rejection) {
		return Manifest{}, &Rejection{Reason: reason, ID: p.ID, Database: database}
	}
	if floor != nil && p.Sequence <= *floor {
		return reject(logging.ReasonSnapshotNotNewer, "")
	}
	m, err := DecodeManifest(manifest)
	derived, idErr := ID(manifest)
	if sum(manifest) != p.ManifestSHA256 || err != nil || idErr != nil || derived != p.ID || m.Sequence != p.Sequence {
		return reject(logging.ReasonChecksumMismatch, "")
	}
	if err := keys.VerifyManifest(m.KeyID, manifest, signature); err != nil {
		return reject(signatureReason(err), "")
	}
	if m.Validate() != nil {
		return reject(logging.ReasonManifestInvalid, "")
	}
	if now == nil {
		return m, nil
	}
	if m.PublishedAt.After(now.Add(futureTolerance)) {
		return reject(logging.ReasonSnapshotFromFuture, "")
	}
	for _, d := range m.Databases {
		if d.Built.After(now.Add(futureTolerance)) {
			return reject(logging.ReasonSnapshotFromFuture, d.Name)
		}
	}
	return m, nil
}

// ErrTooLarge is a pointer, a manifest, or a signature longer than one can be.
var ErrTooLarge = errors.New("the object is larger than a pointer, a manifest, or a signature can be")

// ReadSmall reads a pointer, a manifest, or a signature from the store, within
// limit, and never more than MaxSmallObject of it. A limit of zero is no limit of
// time.
//
// @spec DIST-UPD-001, DIST-SYNC-034, DIST-UPD-035
func ReadSmall(ctx context.Context, store Reader, key string, limit time.Duration) ([]byte, Object, error) {
	if limit > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	body, object, err := store.Get(ctx, key)
	if err != nil {
		return nil, Object{}, err
	}
	defer func() { _ = body.Close() }()
	data, err := io.ReadAll(io.LimitReader(body, MaxSmallObject+1))
	if err != nil {
		return nil, Object{}, err
	}
	if len(data) > MaxSmallObject {
		return nil, Object{}, ErrTooLarge
	}
	return data, object, nil
}
