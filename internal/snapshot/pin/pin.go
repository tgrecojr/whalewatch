// Package pin holds a database snapshot for the length of a scan and lets the
// node sync tell which snapshots it may delete. It is all a worker knows of
// database distribution.
package pin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Names inside a node's snapshots directory.
const (
	CurrentName  = "current"
	LockName     = ".lock"
	VerifiedName = ".verified"
	RetiredName  = ".retired"
	ManifestName = "manifest.json"
	IncomingDir  = ".incoming"
	DeletingDir  = ".deleting"
)

// Why a pin cannot be made.
var (
	ErrNoSnapshot        = errors.New("no snapshot can be pinned")
	ErrUnsupportedSchema = errors.New("a database has a schema this build does not read")
	ErrContended         = errors.New("snapshots were replaced faster than they could be pinned")
)

// tries is how many times a pin begins again when the snapshot is replaced under it.
const tries = 3

// Pinned is a snapshot held for one scan.
type Pinned struct {
	ID      string
	Path    string
	MaxAge  time.Duration
	Release func()
}

// Options are what a pin needs besides the directory.
type Options struct {
	MaxAge time.Duration
	// AfterResolve is called between resolving current and locking, so that
	// tests can replace the snapshot there.
	AfterResolve func()
}

// resolve returns the ID of the snapshot current names, when it is a verified
// snapshot directory under dir.
func resolve(dir string) (id, path string, err error) {
	target, err := os.Readlink(filepath.Join(dir, CurrentName))
	if err != nil {
		return "", "", ErrNoSnapshot
	}
	if filepath.IsAbs(target) {
		if filepath.Clean(filepath.Dir(target)) != filepath.Clean(dir) {
			return "", "", ErrNoSnapshot
		}
		target = filepath.Base(target)
	}
	if target == "" || target != filepath.Base(target) || strings.HasPrefix(target, ".") {
		return "", "", ErrNoSnapshot
	}
	path = filepath.Join(dir, target)
	if _, err := os.Stat(filepath.Join(path, VerifiedName)); err != nil {
		return "", "", ErrNoSnapshot
	}
	return target, path, nil
}

// checkSchemas reads the snapshot's manifest and requires a supported schema for
// each of the three databases.
func checkSchemas(path string) error {
	data, err := os.ReadFile(filepath.Join(path, ManifestName))
	if err != nil {
		return err
	}
	var manifest struct {
		Databases []struct {
			Name   string `json:"name"`
			Schema string `json:"schema"`
		} `json:"databases"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return ErrNoSnapshot
	}
	seen := map[string]bool{}
	for _, d := range manifest.Databases {
		if !SupportedSchema(d.Name, d.Schema) {
			return ErrUnsupportedSchema
		}
		seen[d.Name] = true
	}
	for _, name := range []string{"grype", "trivy", "trivy-java"} {
		if !seen[name] {
			return ErrUnsupportedSchema
		}
	}
	return nil
}

// Pin holds the node's current snapshot.
//
// @spec DIST-PIN-001, DIST-PIN-002, DIST-PIN-003, DIST-PIN-007, DIST-SEC-005
func Pin(dir string, o Options) (Pinned, error) {
	for range tries {
		id, path, err := resolve(dir)
		if err != nil {
			return Pinned{}, err
		}
		if o.AfterResolve != nil {
			o.AfterResolve()
		}
		// The file is opened read-only, which is enough for a shared lock, and
		// close-on-exec, as every file Go opens is, so no scanner inherits it.
		lock, err := os.Open(filepath.Join(path, LockName))
		if err != nil {
			continue
		}
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_SH); err != nil {
			_ = lock.Close()
			continue
		}
		held, errHeld := lock.Stat()
		onDisk, errDisk := os.Stat(filepath.Join(path, LockName))
		if errHeld != nil || errDisk != nil || !os.SameFile(held, onDisk) {
			_ = lock.Close()
			continue
		}
		if err := checkSchemas(path); err != nil {
			_ = lock.Close()
			if errors.Is(err, ErrUnsupportedSchema) || errors.Is(err, ErrNoSnapshot) {
				return Pinned{}, err
			}
			return Pinned{}, fmt.Errorf("%w: %w", ErrNoSnapshot, err)
		}
		var once sync.Once
		return Pinned{ID: id, Path: path, MaxAge: o.MaxAge, Release: func() { once.Do(func() { _ = lock.Close() }) }}, nil
	}
	return Pinned{}, ErrContended
}

// Ready reports whether a pin could be made, holding nothing.
//
// @spec DIST-PIN-006
func Ready(dir string) error {
	_, path, err := resolve(dir)
	if err != nil {
		return err
	}
	if err := checkSchemas(path); err != nil {
		if errors.Is(err, ErrUnsupportedSchema) {
			return err
		}
		return ErrNoSnapshot
	}
	return nil
}

// SupportedSchema reports whether this build reads a database's schema.
//
// @spec DIST-UPD-008
func SupportedSchema(database, schema string) bool {
	switch database {
	case "grype":
		major, _, _ := strings.Cut(schema, ".")
		return major == "6"
	case "trivy":
		return schema == "2"
	case "trivy-java":
		return schema == "1"
	}
	return false
}

// Remove deletes the snapshot directory snapshots/id when no scan holds it, and
// reports whether it did.
//
// @spec DIST-PIN-005
func Remove(snapshots, id string) (bool, error) {
	path := filepath.Join(snapshots, id)
	lock, err := os.Open(filepath.Join(path, LockName))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return false, nil
		}
		return false, err
	}
	deleting := filepath.Join(snapshots, DeletingDir)
	if err := os.MkdirAll(deleting, 0o700); err != nil {
		return false, err
	}
	moved := filepath.Join(deleting, fmt.Sprintf("%s-%d", id, time.Now().UnixNano()))
	if err := os.Rename(path, moved); err != nil {
		return false, err
	}
	return true, removeAll(moved)
}

// removeAll removes a tree whose files and directories are read-only.
func removeAll(root string) error {
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(root)
}
