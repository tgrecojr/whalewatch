//go:build linux || darwin

package snapshot

import (
	"os"
	"path/filepath"
	"syscall"
)

// SyncRunning says whether another process holds the node sync's lock on dir,
// which is the sign of a running node sync. It makes nothing, and holds the lock
// only for the instant it takes to find that it can.
//
// @spec DIST-SYNC-031
func SyncRunning(dir string) bool {
	f, err := os.Open(filepath.Join(dir, syncLockName))
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return err == syscall.EWOULDBLOCK //nolint:errorlint // a bare errno
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck // closing releases it
	return false
}
