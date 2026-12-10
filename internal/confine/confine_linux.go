package confine

import (
	"fmt"
	"os"

	"github.com/landlock-lsm/go-landlock/landlock"
	ll "github.com/landlock-lsm/go-landlock/landlock/syscall"
)

// What a run may do with each kind of path. Nothing but the tool's own binary
// may be executed.
const (
	readFile  = landlock.AccessFSSet(ll.AccessFSReadFile)
	readDir   = landlock.AccessFSSet(ll.AccessFSReadFile | ll.AccessFSReadDir)
	execFile  = landlock.AccessFSSet(ll.AccessFSReadFile | ll.AccessFSExecute)
	writeTree = landlock.AccessFSSet(ll.AccessFSReadFile | ll.AccessFSReadDir | ll.AccessFSWriteFile |
		ll.AccessFSTruncate | ll.AccessFSRemoveDir | ll.AccessFSRemoveFile | ll.AccessFSMakeDir |
		ll.AccessFSMakeReg | ll.AccessFSMakeSym | ll.AccessFSRefer)
)

// available reports whether the kernel offers the Landlock ABI confinement needs.
func available() error {
	abi, err := ll.LandlockGetABIVersion()
	if err != nil {
		return fmt.Errorf("landlock is not available: %w", err)
	}
	if abi < MinimumABI {
		return fmt.Errorf("the kernel offers Landlock ABI %d, and %d is required", abi, MinimumABI)
	}
	return filterAvailable()
}

// restrict confines the calling process, for good, to what allow names. With no
// network rule given, every TCP connection and listener is denied, and a system
// call filter then refuses every socket.
func restrict(allow Confinement) error {
	// Best effort below would otherwise run a tool unconfined on an old kernel.
	if err := available(); err != nil {
		return err
	}
	rules := []landlock.Rule{landlock.PathAccess(execFile, allow.Execute)}
	for _, path := range allow.ReadOnly {
		rights := readFile
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			rights = readDir
		}
		rules = append(rules, landlock.PathAccess(rights, path).IgnoreIfMissing())
	}
	for _, path := range allow.ReadWrite {
		rules = append(rules, landlock.PathAccess(writeTree, path))
	}
	// Everything the newest ABI can deny is asked for, and what this kernel
	// cannot deny is left out: never less than the minimum checked above.
	if err := landlock.V11.BestEffort().Restrict(rules...); err != nil {
		return err
	}
	// Landlock's TCP rules leave Multipath TCP open, and UDP before ABI 10.
	return refuseSockets()
}
