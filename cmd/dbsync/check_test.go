package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func lockHeld(t *testing.T, dir string) func() {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, ".sync.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	return func() { _ = f.Close() }
}

// @spec DIST-SYNC-031
func TestCheckIsHealthyOnlyWhileAnotherProcessHoldsTheLock(t *testing.T) {
	dir := t.TempDir()
	env := func(k string) string {
		if k == "WHALEWATCH_SNAPSHOT_DIR" {
			return dir
		}
		return ""
	}
	if code := check(env); code != 1 {
		t.Errorf("exit code %d with no sync running, want 1", code)
	}
	release := lockHeld(t, dir)
	if code := check(env); code != 0 {
		t.Errorf("exit code %d with the lock held, want 0", code)
	}
	// The check lets go at once: a sync that starts after it can take the lock.
	release()
	if code := check(env); code != 1 {
		t.Errorf("exit code %d after the lock was released, want 1", code)
	}
	again := lockHeld(t, dir)
	again()
}

// A directory that does not exist is not a running sync, and the check makes nothing.
// @spec DIST-SYNC-031
func TestCheckOfADirectoryThatDoesNotExistIsUnhealthyAndMakesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	env := func(k string) string {
		if k == "WHALEWATCH_SNAPSHOT_DIR" {
			return dir
		}
		return ""
	}
	if code := check(env); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the check made the directory: %v", err)
	}
}

// Nothing but the directory need be set.
// @spec DIST-SYNC-031
func TestCheckReadsOnlyTheSnapshotsDirectory(t *testing.T) {
	dir := t.TempDir()
	release := lockHeld(t, dir)
	defer release()
	env := map[string]string{"WHALEWATCH_SNAPSHOT_DIR": dir, "WHALEWATCH_SYNC_INTERVAL": "hunter2", "WHALEWATCH_SNAPSHOT_STORE": "not a store"}
	if code := check(func(k string) string { return env[k] }); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
}
