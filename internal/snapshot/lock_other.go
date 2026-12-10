//go:build !linux && !darwin

package snapshot

import "errors"

// lockFile refuses where the node sync is not supported: a lock that excluded
// nothing would let two syncs, and a sync and a scan, work on one directory.
//
// @spec DIST-SYNC-020
func lockFile(string) (func(), error) {
	return nil, errors.New("the node sync runs only on Linux and macOS")
}
