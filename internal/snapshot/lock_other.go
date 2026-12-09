//go:build !linux && !darwin

package snapshot

// lockFile is a no-op where the node sync is not supported.
func lockFile(string) (func(), error) { return func() {}, nil }
