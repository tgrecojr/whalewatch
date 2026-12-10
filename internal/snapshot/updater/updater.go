// Package updater fetches upstream vulnerability databases, verifies them, and
// publishes signed snapshots to the store. It is the only part of database
// distribution that reaches the internet or writes the store.
package updater

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

// Fetcher fetches one database with the tool that publishes it, into the empty
// cache directory dir, as the tool leaves it.
type Fetcher interface {
	Fetch(ctx context.Context, name, dir string) error
}

// Store is the whole of the store, for the updater.
type Store interface {
	snapshot.Reader
	Head(ctx context.Context, key string) (snapshot.Object, error)
	PutIfAbsent(ctx context.Context, key string, body io.Reader, sha256 string) (bool, error)
	PutPointer(ctx context.Context, body []byte, ifMatch string) error
	List(ctx context.Context, prefix string) ([]snapshot.Object, error)
	Delete(ctx context.Context, key string) error
	// Probe proves that the store enforces conditional writes. It returns
	// snapshot.ErrConditionsIgnored when it does not.
	Probe(ctx context.Context) error
}

// Config is what an updater needs.
type Config struct {
	Store   Store
	Fetcher Fetcher
	Key     ed25519.PrivateKey
	KeyID   string
	MaxAge  time.Duration
	Tools   snapshot.Tools
	Scratch string
	// MaxFileBytes limits each file of a database, by name.
	MaxFileBytes map[string]int64
	// Trusted are the public keys, besides the updater's own, whose snapshots it
	// builds on: the older keys that nodes still trust.
	Trusted snapshot.PublicKeys
	// CallTimeout is how long a request to the store may take, a minute when
	// zero, and UploadTimeout how long the upload of one archive may, 30 minutes
	// when zero.
	CallTimeout   time.Duration
	UploadTimeout time.Duration
	Now           func() time.Time
	Log           *logging.Logger
}

// Result is how a run ended.
type Result struct {
	Published  bool
	SnapshotID string
}

// Updater makes snapshots.
type Updater struct {
	cfg  Config
	keys snapshot.PublicKeys // its own and the trusted ones
}

// New makes an updater.
func New(cfg Config) *Updater {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.CallTimeout <= 0 {
		cfg.CallTimeout = time.Minute
	}
	if cfg.UploadTimeout <= 0 {
		cfg.UploadTimeout = 30 * time.Minute
	}
	keys := snapshot.PublicKeys{}
	for id, key := range cfg.Trusted {
		keys[id] = key
	}
	if public, ok := cfg.Key.Public().(ed25519.PublicKey); ok && len(cfg.Key) == ed25519.PrivateKeySize {
		keys[cfg.KeyID] = public
	}
	return &Updater{cfg: cfg, keys: keys}
}

const (
	futureTolerance = 5 * time.Minute
	defaultMaxFile  = 16 << 30
)

// errRejected is a run that ended because what the store holds failed a check.
var errRejected = errors.New("the store's current snapshot failed a check")

// call makes one request to the store within the time a request may take.
//
// @spec DIST-UPD-035
func (u *Updater) call(ctx context.Context, f func(context.Context) error) error {
	return u.within(ctx, u.cfg.CallTimeout, f)
}

func (u *Updater) within(ctx context.Context, limit time.Duration, f func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return f(ctx)
}

// candidate is a database that was fetched and passed its checks.
type candidate struct {
	name  string
	root  string
	built time.Time
	info  snapshot.DBInfo
}

// packed is a database ready to upload.
type packed struct {
	database snapshot.Database
	path     string
}

// Run is one run of the updater.
//
// @spec DIST-UPD-001, DIST-UPD-002, DIST-UPD-003, DIST-UPD-004, DIST-UPD-005, DIST-UPD-016, DIST-UPD-018, DIST-UPD-020, DIST-UPD-025, DIST-UPD-032
func (u *Updater) Run(ctx context.Context) (Result, error) {
	began := time.Now()
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	// The pointer's safety and the immutability of archive names rest on the
	// store enforcing conditional writes, and a store that does not shows no error.
	if err := u.call(ctx, u.cfg.Store.Probe); err != nil {
		if errors.Is(err, snapshot.ErrConditionsIgnored) {
			u.cfg.Log.ServiceRefused([]string{"WHALEWATCH_SNAPSHOT_STORE"})
			return Result{}, err
		}
		return Result{}, u.failed("", logging.ErrorStorageUnavailable, err)
	}
	current, currentID, etag, err := u.readCurrent(ctx)
	if errors.Is(err, errRejected) {
		return Result{}, err // logged as the rejection it is
	}
	if err != nil {
		return Result{}, u.failed("", logging.ErrorStorageUnavailable, err)
	}
	work, err := os.MkdirTemp(u.cfg.Scratch, "run-")
	if err != nil {
		return Result{}, u.failed("", logging.ErrorInternal, err)
	}
	defer func() { _ = os.RemoveAll(work) }()

	var accepted []candidate
	for _, name := range snapshot.Names() {
		if err := ctx.Err(); err != nil {
			return Result{}, err // a run that is stopped fetches nothing more
		}
		c, ok := u.fetch(ctx, work, name, current, currentID)
		if ok {
			accepted = append(accepted, c)
		}
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	// A current snapshot signed with another key is published again under this
	// one, so that the other can be taken out of the nodes' lists.
	resign := current != nil && current.KeyID != u.cfg.KeyID
	if (len(accepted) == 0 && !resign) || (current == nil && len(accepted) < len(snapshot.Names())) {
		return Result{}, nil
	}

	manifest, files, err := u.assemble(work, current, accepted)
	if err != nil {
		return Result{}, u.failed("", logging.ErrorInternal, err)
	}
	raw, err := manifest.Encode()
	if err != nil {
		return Result{}, u.failed("", logging.ErrorInternal, err)
	}
	id, err := snapshot.ID(raw)
	if err != nil {
		return Result{}, u.failed("", logging.ErrorInternal, err)
	}
	if err := u.upload(ctx, id, raw, files, etag); err != nil {
		return Result{}, err
	}
	u.cfg.Log.DBSnapshotPublished(logging.DBSnapshotPublishedEvent{SnapshotID: id, Duration: time.Since(began)})
	u.expire(ctx, id, manifest.Sequence)
	return Result{Published: true, SnapshotID: id}, nil
}

// failed logs a publication failure and returns it.
func (u *Updater) failed(id string, code logging.ErrorCode, err error) error {
	u.cfg.Log.DBPublishFailed(logging.DBPublishFailedEvent{SnapshotID: id, ErrorCode: code})
	return fmt.Errorf("publishing failed (%s): %w", code, err)
}

// readCurrent reads the pointer, the manifest it names, and that manifest's
// signature, and holds them to the check a node makes. What a run builds on is
// carried into a snapshot the updater signs, so nothing is taken from the store
// that someone else could have written: a pointer or a manifest that fails the
// check is logged as rejected and ends the run.
//
// @spec DIST-UPD-001, DIST-UPD-031, DIST-SEC-007
func (u *Updater) readCurrent(ctx context.Context) (*snapshot.Manifest, string, string, error) {
	pointer, object, err := snapshot.ReadSmall(ctx, u.cfg.Store, snapshot.PointerKey, u.cfg.CallTimeout)
	if errors.Is(err, snapshot.ErrNotFound) {
		return nil, "", "", nil
	}
	if err != nil {
		return nil, "", "", err
	}
	rejected := func(r *snapshot.Rejection) (*snapshot.Manifest, string, string, error) {
		u.cfg.Log.DBSnapshotRejected(logging.DBSnapshotRejectedEvent{SnapshotID: r.ID, Database: r.Database, Reason: r.Reason})
		return nil, "", "", fmt.Errorf("%w: %s", errRejected, r.Reason)
	}
	p, rejection := snapshot.CheckPointer(pointer, u.keys)
	if rejection != nil {
		return rejected(rejection)
	}
	manifest, _, err := snapshot.ReadSmall(ctx, u.cfg.Store, snapshot.ManifestKey(p.ID), u.cfg.CallTimeout)
	if err != nil {
		return nil, "", "", err
	}
	signature, _, err := snapshot.ReadSmall(ctx, u.cfg.Store, snapshot.SignatureKey(p.ID), u.cfg.CallTimeout)
	if err != nil {
		return nil, "", "", err
	}
	m, rejection := snapshot.CheckAuthentic(pointer, manifest, signature, u.keys)
	if rejection != nil {
		return rejected(rejection)
	}
	return &m, p.ID, object.ETag, nil
}

func currentDatabase(m *snapshot.Manifest, name string) (snapshot.Database, bool) {
	if m == nil {
		return snapshot.Database{}, false
	}
	for _, d := range m.Databases {
		if d.Name == name {
			return d, true
		}
	}
	return snapshot.Database{}, false
}

// fetch runs the tool for one database and checks what it left.
func (u *Updater) fetch(ctx context.Context, work, name string, current *snapshot.Manifest, currentID string) (candidate, bool) {
	root, err := os.MkdirTemp(work, name+"-")
	if err == nil {
		err = u.cfg.Fetcher.Fetch(ctx, name, root)
	}
	if err != nil {
		if ctx.Err() == nil { // a fetch that was stopped did not fail
			u.cfg.Log.DBFetchFailed(logging.DBFetchFailedEvent{Database: name, ErrorCode: logging.ErrorUpstreamUnavailable})
		}
		return candidate{}, false
	}
	reject := func(reason logging.ReasonCode) (candidate, bool) {
		u.cfg.Log.DBSnapshotRejected(logging.DBSnapshotRejectedEvent{SnapshotID: currentID, Database: name, Reason: reason})
		return candidate{}, false
	}
	if err := u.inspect(root, name); err != nil {
		return reject(logging.ReasonDatabaseUnreadable)
	}
	info, err := snapshot.VerifyDatabase(ctx, name, root)
	if err != nil {
		var refused *snapshot.VerifyError
		if errors.As(err, &refused) {
			return reject(refused.Reason)
		}
		return reject(logging.ReasonDatabaseUnreadable)
	}
	// The age limit stops an upstream that has gone stale from replacing what is
	// published. A first run has nothing published: an old database is then
	// better than none, and every node says how old it is.
	//
	// @spec DIST-UPD-010
	now := u.cfg.Now()
	switch {
	case info.Built.After(now.Add(futureTolerance)):
		return reject(logging.ReasonSnapshotFromFuture)
	case current != nil && now.Sub(info.Built) > u.cfg.MaxAge:
		return reject(logging.ReasonDatabaseTooOld)
	}
	if held, ok := currentDatabase(current, name); ok {
		switch {
		case info.Built.Equal(held.Built):
			return candidate{}, false // already published; nothing to say
		case info.Built.Before(held.Built):
			return reject(logging.ReasonDatabaseNotNewer)
		}
	}
	return candidate{name: name, root: root, built: info.Built, info: info}, true
}

// inspect requires exactly the files of the database, each a regular file within
// its limit, after removing the file Grype leaves beside its database.
//
// @spec DIST-UPD-007
func (u *Updater) inspect(root, name string) error {
	if name == snapshot.Grype {
		_ = os.Remove(filepath.Join(root, "grype", "6", "last_update_check"))
	}
	limit := u.cfg.MaxFileBytes[name]
	if limit == 0 {
		limit = defaultMaxFile
	}
	want := snapshot.Files(name)
	var found []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() > limit {
			return fmt.Errorf("%s is not a regular file within its limit", path)
		}
		rel, err := filepath.Rel(root, path)
		found = append(found, filepath.ToSlash(rel))
		return err
	})
	if err != nil {
		return err
	}
	slices.Sort(found)
	if !slices.Equal(found, want) {
		return errors.New("the database does not have exactly its files")
	}
	return nil
}

// assemble packs the new databases and makes the manifest naming a version of all
// three. The databases it does not pack are those of the current manifest, which
// readCurrent verified.
//
// @spec DIST-SNAP-004, DIST-SNAP-005, DIST-UPD-036, DIST-SEC-007
func (u *Updater) assemble(work string, current *snapshot.Manifest, accepted []candidate) (snapshot.Manifest, map[string]string, error) {
	now := u.cfg.Now().UTC().Truncate(time.Second)
	m := snapshot.Manifest{PublishedAt: now, Sequence: now.Unix(), KeyID: u.cfg.KeyID, Tools: u.cfg.Tools}
	if current != nil && current.Sequence >= m.Sequence {
		if current.Sequence == math.MaxInt64 {
			return snapshot.Manifest{}, nil, errors.New("the sequence cannot grow")
		}
		m.Sequence = current.Sequence + 1
	}
	files := map[string]string{} // archive key -> path of the archive to upload
	for _, name := range snapshot.Names() {
		var c *candidate
		for i := range accepted {
			if accepted[i].name == name {
				c = &accepted[i]
			}
		}
		if c == nil {
			held, _ := currentDatabase(current, name)
			m.Databases = append(m.Databases, held)
			continue
		}
		p, err := pack(work, *c)
		if err != nil {
			return snapshot.Manifest{}, nil, err
		}
		m.Databases = append(m.Databases, p.database)
		files[snapshot.DatabaseKey(name, p.database.SHA256)] = p.path
	}
	// Nothing is signed that a node would refuse for its shape.
	if err := m.Validate(); err != nil {
		return snapshot.Manifest{}, nil, err
	}
	return m, files, nil
}

// pack writes a database as a tar archive compressed with zstd, in a file, with
// the digests the manifest needs.
func pack(work string, c candidate) (packed, error) {
	out, err := os.CreateTemp(work, c.name+"-archive-")
	if err != nil {
		return packed{}, err
	}
	defer func() { _ = out.Close() }()
	archiveSum := sha256.New()
	// One frame, with a window no larger than a node will allocate.
	//
	// @spec DIST-SNAP-012
	zw, err := zstd.NewWriter(io.MultiWriter(out, archiveSum), zstd.WithWindowSize(snapshot.MaxWindow))
	if err != nil {
		return packed{}, err
	}
	tw := tar.NewWriter(zw)
	d := snapshot.Database{Name: c.name, Built: c.built, Schema: c.info.Schema}
	for _, rel := range snapshot.Files(c.name) {
		f, err := os.Open(filepath.Join(c.root, filepath.FromSlash(rel)))
		if err != nil {
			return packed{}, err
		}
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return packed{}, err
		}
		if err := tw.WriteHeader(&tar.Header{Name: rel, Typeflag: tar.TypeReg, Mode: 0o644, Size: info.Size()}); err != nil {
			_ = f.Close()
			return packed{}, err
		}
		fileSum := sha256.New()
		n, err := io.Copy(io.MultiWriter(tw, fileSum), f)
		_ = f.Close()
		if err != nil {
			return packed{}, err
		}
		d.UnpackedSize += n
		d.Files = append(d.Files, snapshot.File{Path: rel, Size: n, SHA256: hex.EncodeToString(fileSum.Sum(nil))})
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		return packed{}, err
	}
	st, err := out.Stat()
	if err != nil {
		return packed{}, err
	}
	d.SHA256, d.Size = hex.EncodeToString(archiveSum.Sum(nil)), st.Size()
	return packed{database: d, path: out.Name()}, nil
}

// upload writes the archives, then the manifest, then its signature, then the
// pointer, last and only if it is unchanged.
//
// @spec DIST-UPD-013, DIST-UPD-014, DIST-UPD-015, DIST-UPD-019
func (u *Updater) upload(ctx context.Context, id string, manifest []byte, archives map[string]string, etag string) error {
	store := u.cfg.Store
	for _, key := range slices.Sorted(func(yield func(string) bool) {
		for k := range archives {
			if !yield(k) {
				return
			}
		}
	}) {
		if err := u.putArchive(ctx, key, archives[key]); err != nil {
			return err
		}
	}
	sum := sha256.Sum256(manifest)
	put := func(key string, data []byte) error {
		digest := sha256.Sum256(data)
		return u.call(ctx, func(ctx context.Context) error {
			_, err := store.PutIfAbsent(ctx, key, bytes.NewReader(data), hex.EncodeToString(digest[:]))
			return err
		})
	}
	if err := put(snapshot.ManifestKey(id), manifest); err != nil {
		return u.failed(id, logging.ErrorStorageUnavailable, err)
	}
	if err := put(snapshot.SignatureKey(id), snapshot.SignManifest(u.cfg.Key, manifest)); err != nil {
		return u.failed(id, logging.ErrorStorageUnavailable, err)
	}
	m, err := snapshot.DecodeManifest(manifest)
	if err != nil {
		return u.failed(id, logging.ErrorInternal, err)
	}
	pointer, err := json.Marshal(snapshot.NewPointer(u.cfg.Key, u.cfg.KeyID, id, m.Sequence, hex.EncodeToString(sum[:])))
	if err != nil {
		return u.failed(id, logging.ErrorInternal, err)
	}
	if err := u.call(ctx, func(ctx context.Context) error { return store.PutPointer(ctx, pointer, etag) }); err != nil {
		if errors.Is(err, snapshot.ErrConflict) {
			return u.failed(id, logging.ErrorPublishConflict, err)
		}
		return u.failed(id, logging.ErrorStorageUnavailable, err)
	}
	return nil
}

// putArchive uploads one archive unless the store already has an object of its
// name, which must then be the same.
func (u *Updater) putArchive(ctx context.Context, key, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return u.failed("", logging.ErrorInternal, err)
	}
	defer func() { _ = f.Close() }()
	sum := sha256.New()
	size, err := io.Copy(sum, f)
	if err != nil {
		return u.failed("", logging.ErrorInternal, err)
	}
	checksum := hex.EncodeToString(sum.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return u.failed("", logging.ErrorInternal, err)
	}
	var created bool
	err = u.within(ctx, u.cfg.UploadTimeout, func(ctx context.Context) (err error) {
		created, err = u.cfg.Store.PutIfAbsent(ctx, key, f, checksum)
		return err
	})
	if err != nil {
		return u.failed("", logging.ErrorStorageUnavailable, err)
	}
	if created {
		return nil
	}
	var object snapshot.Object
	err = u.call(ctx, func(ctx context.Context) (err error) {
		object, err = u.cfg.Store.Head(ctx, key)
		return err
	})
	if err != nil {
		return u.failed("", logging.ErrorStorageUnavailable, err)
	}
	if object.Size != size || (object.SHA256 != "" && object.SHA256 != checksum) {
		return u.failed("", logging.ErrorPublishConflict, fmt.Errorf("the object %s differs from the archive", key))
	}
	return nil
}
