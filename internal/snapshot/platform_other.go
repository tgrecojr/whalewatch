//go:build !linux && !darwin

package snapshot

import "errors"

// localFilesystem refuses where the node sync cannot tell what a directory is on.
//
// @spec DIST-SYNC-020
func localFilesystem(string) error {
	return errors.New("the node sync runs only on Linux and macOS")
}
