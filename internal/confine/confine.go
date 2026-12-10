// Package confine runs a tool confined by the kernel: to the files its run
// needs, and to no network. The worker starts its own binary again as a
// launcher, which confines itself and then becomes the tool, since Landlock
// confines only the caller and what the caller later starts.
package confine

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"
)

// ErrUnavailable is why a worker that cannot confine its tools is not ready.
var ErrUnavailable = errors.New("tools cannot be confined")

// Confinement is what one tool run may touch. Everything else, and the network,
// is denied.
type Confinement struct {
	Execute   string   // the tool's binary, which may be read and executed
	ReadOnly  []string // files and directories the run may read
	ReadWrite []string // directories the run may read and write
}

// Flag is the first argument of a process that is to act as the launcher.
const Flag = "--confine"

// MinimumABI is the first Landlock ABI that can deny TCP as well as files.
const MinimumABI = 4

// Launcher confines tools by starting this program again in launcher mode.
type Launcher struct {
	self string
}

// New returns the launcher that starts the running program again.
func New() (*Launcher, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return &Launcher{self: self}, nil
}

// Check says why tools cannot be confined here, or nil when they can.
//
// @spec SCAN-CONF-005
func (l *Launcher) Check() error {
	if err := available(); err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return nil
}

// Wrap gives the command that runs a tool confined to what allow names.
//
// @spec SCAN-CONF-001, SCAN-CONF-006
func (l *Launcher) Wrap(path string, args []string, allow Confinement) (string, []string, error) {
	if err := l.Check(); err != nil {
		return "", nil, err
	}
	rules, err := json.Marshal(allow)
	if err != nil {
		return "", nil, err
	}
	return l.self, append([]string{Flag, string(rules), path}, args...), nil
}

// FailedExit is the launcher's exit code when it could not confine itself or
// become the tool: the shell's for a command that could not be executed.
const FailedExit = 126

// Main is the launcher: given what followed Flag on its command line, it
// confines itself and becomes the tool. It returns only when it could not, with
// the exit code to end with, and then nothing has run. It says nothing: its
// streams are the tool's, which the worker discards.
//
// @spec SCAN-CONF-001, SCAN-CONF-002, SCAN-CONF-003, SCAN-CONF-006, SCAN-CONF-007, SCAN-CONF-008
func Main(args []string) int {
	_ = launch(args) // it returned, so it failed
	return FailedExit
}

func launch(args []string) error {
	if len(args) < 2 {
		return errors.New("the rules and the tool's path are required")
	}
	var allow Confinement
	if err := json.Unmarshal([]byte(args[0]), &allow); err != nil {
		return err
	}
	if err := restrict(allow); err != nil {
		return err
	}
	return syscall.Exec(args[1], args[1:], os.Environ()) //nolint:gosec // the worker built the command
}
