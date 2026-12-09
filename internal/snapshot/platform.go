package snapshot

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// Platform is what the node sync asks of the machine. Its nil fields are the real
// thing.
type Platform struct {
	// FreeBytes is the space free where dir is.
	FreeBytes func(dir string) (int64, error)
	// CheckLocal returns an error when dir is on a network or FUSE filesystem.
	CheckLocal func(dir string) error
	// CheckLocks returns an error when two opens of a lock file do not exclude each other.
	CheckLocks func(lockFile string) error
	// SameFilesystem reports whether two directories are on one filesystem.
	SameFilesystem func(a, b string) (bool, error)
	// Link makes a hard link.
	Link func(oldname, newname string) error
	// Fault returns an error at a named step to simulate a failure there. The
	// steps are "download:NAME", "copy:NAME", "verify", "flush", "move", "link",
	// and "floor".
	Fault func(step string) error
}

func (p Platform) freeBytes(dir string) (int64, error) {
	if p.FreeBytes != nil {
		return p.FreeBytes(dir)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil //nolint:gosec // block counts fit
}

func (p Platform) checkLocal(dir string) error {
	if p.CheckLocal != nil {
		return p.CheckLocal(dir)
	}
	return localFilesystem(dir)
}

func (p Platform) checkLocks(lockFile string) error {
	if p.CheckLocks != nil {
		return p.CheckLocks(lockFile)
	}
	return locksExclude(lockFile)
}

func (p Platform) sameFilesystem(a, b string) (bool, error) {
	if p.SameFilesystem != nil {
		return p.SameFilesystem(a, b)
	}
	var sa, sb syscall.Stat_t
	if err := syscall.Stat(a, &sa); err != nil {
		return false, err
	}
	if err := syscall.Stat(b, &sb); err != nil {
		return false, err
	}
	return sa.Dev == sb.Dev, nil
}

func (p Platform) link(oldname, newname string) error {
	if p.Link != nil {
		return p.Link(oldname, newname)
	}
	return os.Link(oldname, newname)
}

func (p Platform) fault(step string) error {
	if p.Fault != nil {
		return p.Fault(step)
	}
	return nil
}

// locksExclude checks that two separate opens of one file exclude each other, as
// they do on a local filesystem.
func locksExclude(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	a, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = a.Close(); _ = os.Remove(path) }()
	b, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = b.Close() }()
	if err := syscall.Flock(int(a.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	if err := syscall.Flock(int(b.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		return errors.New("two opens of a lock file do not exclude each other")
	}
	return nil
}
