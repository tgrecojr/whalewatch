//go:build !linux && !darwin

package snapshot

func localFilesystem(string) error { return nil }
