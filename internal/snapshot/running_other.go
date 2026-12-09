//go:build !linux && !darwin

package snapshot

// SyncRunning cannot tell where the node sync is not supported.
func SyncRunning(string) bool { return false }
