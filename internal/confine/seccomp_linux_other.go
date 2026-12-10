//go:build linux && !amd64 && !arm64

package confine

import "errors"

var errNoFilter = errors.New("the system call filter is written for amd64 and arm64 only")

func filterAvailable() error { return errNoFilter }

func refuseSockets() error { return errNoFilter }
