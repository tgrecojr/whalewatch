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
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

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
	Now          func() time.Time
	Log          *logging.Logger
}

// Result is how a run ended.
type Result struct {
	Published  bool
	SnapshotID string
}

// Updater makes snapshots.
type Updater struct{ cfg Config }

// New makes an updater.
func New(cfg Config) *Updater {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Updater{cfg: cfg}
}

const (
	futureTolerance = 5 * time.Minute
	keptManifests   = 24
	expiry          = 24 * time.Hour
	defaultMaxFile  = 16 << 30
)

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
// @spec DIST-UPD-001, DIST-UPD-002, DIST-UPD-003, DIST-UPD-004, DIST-UPD-005, DIST-UPD-016, DIST-UPD-018, DIST-UPD-020, DIST-UPD-025
func (u *Updater) Run(ctx context.Context) (Result, error) {
	began := time.Now()
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	// The pointer's safety and the immutability of archive names rest on the
	// store enforcing conditional writes, and a store that does not shows no error.
	if err := u.cfg.Store.Probe(ctx); err != nil {
		if errors.Is(err, snapshot.ErrConditionsIgnored) {
			u.cfg.Log.ServiceRefused([]string{"WHALEWATCH_SNAPSHOT_STORE"})
			return Result{}, err
		}
		return Result{}, u.failed("", logging.ErrorStorageUnavailable, err)
	}
	current, currentID, etag, err := u.readCurrent(ctx)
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
	if len(accepted) == 0 || (current == nil && len(accepted) < len(snapshot.Names())) {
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

// readCurrent reads the pointer and the manifest it names.
func (u *Updater) readCurrent(ctx context.Context) (*snapshot.Manifest, string, string, error) {
	body, object, err := u.cfg.Store.Get(ctx, snapshot.PointerKey)
	if errors.Is(err, snapshot.ErrNotFound) {
		return nil, "", "", nil
	}
	if err != nil {
		return nil, "", "", err
	}
	data, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil {
		return nil, "", "", err
	}
	var p snapshot.Pointer
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, "", "", errors.New("the pointer is not valid")
	}
	m, err := u.readManifest(ctx, p.ID)
	if err != nil {
		return nil, "", "", err
	}
	return &m, p.ID, object.ETag, nil
}

func (u *Updater) readManifest(ctx context.Context, id string) (snapshot.Manifest, error) {
	body, _, err := u.cfg.Store.Get(ctx, snapshot.ManifestKey(id))
	if err != nil {
		return snapshot.Manifest{}, err
	}
	defer func() { _ = body.Close() }()
	data, err := io.ReadAll(body)
	if err != nil {
		return snapshot.Manifest{}, err
	}
	return snapshot.DecodeManifest(data)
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
	now := u.cfg.Now()
	switch {
	case info.Built.After(now.Add(futureTolerance)):
		return reject(logging.ReasonSnapshotFromFuture)
	case now.Sub(info.Built) > u.cfg.MaxAge:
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
	want := expectedFiles(name)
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

func expectedFiles(name string) []string {
	var files []string
	switch name {
	case snapshot.Grype:
		files = []string{"grype/6/vulnerability.db", "grype/6/import.json"}
	case snapshot.Trivy:
		files = []string{"trivy/db/trivy.db", "trivy/db/metadata.json"}
	case snapshot.TrivyJava:
		files = []string{"trivy/java-db/trivy-java.db", "trivy/java-db/metadata.json"}
	}
	slices.Sort(files)
	return files
}

// assemble packs the new databases and makes the manifest naming a version of all
// three.
//
// @spec DIST-SNAP-004, DIST-SNAP-005
func (u *Updater) assemble(work string, current *snapshot.Manifest, accepted []candidate) (snapshot.Manifest, map[string]string, error) {
	now := u.cfg.Now().UTC().Truncate(time.Second)
	m := snapshot.Manifest{PublishedAt: now, Sequence: now.Unix(), KeyID: u.cfg.KeyID, Tools: u.cfg.Tools}
	if current != nil && current.Sequence >= m.Sequence {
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
	zw, err := zstd.NewWriter(io.MultiWriter(out, archiveSum))
	if err != nil {
		return packed{}, err
	}
	tw := tar.NewWriter(zw)
	d := snapshot.Database{Name: c.name, Built: c.built, Schema: c.info.Schema}
	for _, rel := range expectedFiles(c.name) {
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
	if _, err := store.PutIfAbsent(ctx, snapshot.ManifestKey(id), bytes.NewReader(manifest), hex.EncodeToString(sum[:])); err != nil {
		return u.failed(id, logging.ErrorStorageUnavailable, err)
	}
	signature := snapshot.SignManifest(u.cfg.Key, manifest)
	signatureSum := sha256.Sum256(signature)
	if _, err := store.PutIfAbsent(ctx, snapshot.SignatureKey(id), bytes.NewReader(signature), hex.EncodeToString(signatureSum[:])); err != nil {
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
	if err := store.PutPointer(ctx, pointer, etag); err != nil {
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
	created, err := u.cfg.Store.PutIfAbsent(ctx, key, f, checksum)
	if err != nil {
		return u.failed("", logging.ErrorStorageUnavailable, err)
	}
	if created {
		return nil
	}
	object, err := u.cfg.Store.Head(ctx, key)
	if err != nil {
		return u.failed("", logging.ErrorStorageUnavailable, err)
	}
	if object.Size != size || (object.SHA256 != "" && object.SHA256 != checksum) {
		return u.failed("", logging.ErrorPublishConflict, fmt.Errorf("the object %s differs from the archive", key))
	}
	return nil
}

// expire removes what has expired, after a run that published.
//
// @spec DIST-UPD-017
func (u *Updater) expire(ctx context.Context, currentID string, currentSequence int64) {
	now := u.cfg.Now()
	objects, err := u.cfg.Store.List(ctx, "snapshots/")
	if err != nil {
		return
	}
	type entry struct {
		id       string
		sequence int64
		modified time.Time
		keys     []string
	}
	byID := map[string]*entry{}
	for _, o := range objects {
		parts := strings.Split(o.Key, "/")
		if len(parts) != 3 {
			continue
		}
		e := byID[parts[1]]
		if e == nil {
			e = &entry{id: parts[1]}
			byID[parts[1]] = e
		}
		e.keys = append(e.keys, o.Key)
		if parts[2] == "manifest.json" {
			e.modified = o.Modified
			if m, err := u.readManifest(ctx, parts[1]); err == nil {
				e.sequence = m.Sequence
			}
		}
	}
	var lower []*entry
	kept := map[string]bool{currentID: true}
	for _, e := range byID {
		switch {
		case e.id == currentID:
		case e.sequence < currentSequence:
			lower = append(lower, e)
		case now.Sub(e.modified) <= expiry:
			kept[e.id] = true // a run in progress
		}
	}
	slices.SortFunc(lower, func(a, b *entry) int { return int(b.sequence - a.sequence) })
	for i, e := range lower {
		if i < keptManifests {
			kept[e.id] = true
		}
	}
	named := map[string]bool{}
	for id, e := range byID {
		if !kept[id] {
			for _, key := range e.keys {
				_ = u.cfg.Store.Delete(ctx, key)
			}
			continue
		}
		if m, err := u.readManifest(ctx, id); err == nil {
			for _, d := range m.Databases {
				named[snapshot.DatabaseKey(d.Name, d.SHA256)] = true
			}
		}
	}
	archives, err := u.cfg.Store.List(ctx, "databases/")
	if err != nil {
		return
	}
	for _, o := range archives {
		if !named[o.Key] && now.Sub(o.Modified) > expiry {
			_ = u.cfg.Store.Delete(ctx, o.Key)
		}
	}
}

// Settings are the updater's settings.
type Settings struct {
	Store                 string
	SigningKeyFile        string
	SigningKeyID          string
	GrypeDBURL            string
	TrivyDBRepository     string
	TrivyJavaDBRepository string
	// The login to a Trivy mirror, from the files that hold it; both empty when
	// none is set. They are secret and are never logged.
	TrivyUsername, TrivyPassword string
	MaxAge                       time.Duration
}

// ParseSettings reads the updater's settings from the environment, and the key
// file it names.
//
// @spec DIST-CFG-001, DIST-CFG-002, DIST-CFG-003, DIST-UPD-021, DIST-UPD-022, DIST-UPD-030
func ParseSettings(getenv func(string) string) (Settings, ed25519.PrivateKey, error) {
	env := &snapshot.Env{Get: getenv}
	s := Settings{
		Store:                 env.Required("WHALEWATCH_SNAPSHOT_STORE"),
		SigningKeyFile:        env.Required("WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE"),
		SigningKeyID:          env.Required("WHALEWATCH_SNAPSHOT_SIGNING_KEY_ID"),
		GrypeDBURL:            getenv("WHALEWATCH_GRYPE_DB_URL"),
		TrivyDBRepository:     getenv("WHALEWATCH_TRIVY_DB_REPOSITORY"),
		TrivyJavaDBRepository: getenv("WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY"),
		MaxAge:                env.Duration("WHALEWATCH_DATABASE_MAX_AGE", 48*time.Hour),
	}
	if s.GrypeDBURL != "" && !isHTTPSURL(s.GrypeDBURL) {
		env.Fail("WHALEWATCH_GRYPE_DB_URL")
	}
	if s.TrivyDBRepository != "" && !isRepository(s.TrivyDBRepository) {
		env.Fail("WHALEWATCH_TRIVY_DB_REPOSITORY")
	}
	if s.TrivyJavaDBRepository != "" && !isRepository(s.TrivyJavaDBRepository) {
		env.Fail("WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY")
	}
	s.TrivyUsername, s.TrivyPassword = readMirrorLogin(env, s)
	var key ed25519.PrivateKey
	if s.SigningKeyFile != "" {
		data, err := os.ReadFile(s.SigningKeyFile)
		if err == nil {
			key, err = snapshot.ParsePrivateKey(data)
		}
		if err != nil {
			env.Fail("WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE")
		}
	}
	if err := env.Err(); err != nil {
		return Settings{}, nil, err
	}
	return s, key, nil
}

// isHTTPSURL says whether a setting is an https URL of a host, with no credentials.
func isHTTPSURL(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

// repositoryName is an OCI repository as a tool takes it: a registry, a path, and
// a tag or a digest, with no scheme, space, or query, and not beginning with a dash.
var repositoryName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/@-]*$`)

func isRepository(value string) bool {
	return repositoryName.MatchString(value) && !strings.Contains(value, "://")
}

const (
	usernameFile = "WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE"
	passwordFile = "WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE"
)

// readMirrorLogin reads the login to a Trivy mirror from its two files, and names
// every setting that stops it being used. A login is used only as a pair, and only
// with both repositories named, so that Trivy never offers it to a host the
// operator did not name.
func readMirrorLogin(env *snapshot.Env, s Settings) (username, password string) {
	userSet, passSet := env.Get(usernameFile) != "", env.Get(passwordFile) != ""
	if !userSet && !passSet {
		return "", ""
	}
	switch {
	case !userSet:
		env.Fail(usernameFile)
	case !passSet:
		env.Fail(passwordFile)
	}
	if s.TrivyDBRepository == "" {
		env.Fail("WHALEWATCH_TRIVY_DB_REPOSITORY")
	}
	if s.TrivyJavaDBRepository == "" {
		env.Fail("WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY")
	}
	read := func(name string) string {
		data, err := os.ReadFile(env.Get(name))
		if err != nil {
			env.Fail(name)
			return ""
		}
		v := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		if v == "" || strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f || r == ',' || unicode.IsSpace(r) }) {
			env.Fail(name)
			return ""
		}
		return v
	}
	if userSet {
		username = read(usernameFile)
	}
	if passSet {
		password = read(passwordFile)
	}
	return username, password
}
