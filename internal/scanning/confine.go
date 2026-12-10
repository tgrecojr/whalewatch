package scanning

import "github.com/tgrecojr/whalewatch/internal/confine"

// ErrConfinementUnavailable is why a worker that cannot confine its tools is
// not ready.
var ErrConfinementUnavailable = confine.ErrUnavailable

// Confinement is what one tool run may touch. Everything else, and the network,
// is denied.
type Confinement = confine.Confinement

// Confiner arranges for a tool to run confined by the kernel. The worker
// process supplies it: this package makes none, so that no setting and no
// default can run a tool unconfined.
//
// @spec SCAN-CONF-004
type Confiner interface {
	// Check says why tools cannot be confined here, or nil when they can.
	Check() error
	// Wrap gives the program and arguments that run a tool confined.
	Wrap(path string, args []string, allow Confinement) (string, []string, error)
}
