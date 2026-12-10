//go:build !linux

package confine

import (
	"errors"
)

var errNotLinux = errors.New("tools can be confined only on Linux")

func available() error { return errNotLinux }

func restrict(Confinement) error { return errNotLinux }
