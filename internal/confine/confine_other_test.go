//go:build !linux

package confine

import (
	"errors"
	"testing"
)

func cleanUp() {}

// @spec SCAN-CONF-005
func TestNothingCanBeConfinedOffLinux(t *testing.T) {
	launcher, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := launcher.Check(); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Check: %v", err)
	}
	if _, _, err := launcher.Wrap("/bin/sh", nil, Confinement{Execute: "/bin/sh"}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Wrap: %v", err)
	}
}
