//go:build linux && (amd64 || arm64)

package confine

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Where the kernel puts what a filter reads of a system call: its number, then
// the architecture whose table that number is of.
const (
	offsetNumber = 0
	offsetArch   = 4
)

// refused are the calls a confined tool is refused: socket, which makes a
// socket of any kind, and io_uring_setup, through which one can be made
// without that call.
var refused = []uint32{unix.SYS_SOCKET, unix.SYS_IO_URING_SETUP}

// socketFilter is the program the kernel runs on each system call of a
// confined tool. A call through another architecture's table ends the process,
// as its numbers mean other calls; a refused call fails with a permission
// error; every other call goes ahead.
func socketFilter() []unix.SockFilter {
	const (
		allow  = unix.SECCOMP_RET_ALLOW
		deny   = unix.SECCOMP_RET_ERRNO | uint32(unix.EACCES)
		kill   = unix.SECCOMP_RET_KILL_PROCESS
		load   = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		equal  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		above  = unix.BPF_JMP | unix.BPF_JGT | unix.BPF_K
		answer = unix.BPF_RET | unix.BPF_K
	)
	program := []unix.SockFilter{
		{Code: load, K: offsetArch},
		{Code: equal, K: nativeArch, Jt: 1, Jf: 0},
		{Code: answer, K: kill},
		{Code: load, K: offsetNumber},
	}
	if highestNative != 0xffffffff {
		program = append(program,
			unix.SockFilter{Code: above, K: highestNative, Jt: 0, Jf: 1},
			unix.SockFilter{Code: answer, K: kill},
		)
	}
	for _, number := range refused {
		program = append(program,
			unix.SockFilter{Code: equal, K: number, Jt: 0, Jf: 1},
			unix.SockFilter{Code: answer, K: deny},
		)
	}
	return append(program, unix.SockFilter{Code: answer, K: allow})
}

// filterAvailable reports whether the kernel can install a filter that refuses
// a call with an error. It asks, and changes nothing.
func filterAvailable() error {
	action := uint32(unix.SECCOMP_RET_ERRNO)
	//nolint:gosec // the kernel reads one word at the pointer
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_ACTION_AVAIL, 0, uintptr(unsafe.Pointer(&action))); errno != 0 {
		return fmt.Errorf("the kernel cannot filter system calls: %w", errno)
	}
	return nil
}

// refuseSockets installs the filter on every thread of the calling process, for
// good: it is kept across becoming the tool and by everything the tool starts.
// The process must already be unable to gain privileges, which confining it
// with Landlock has made so.
//
// @spec SCAN-CONF-008
func refuseSockets() error {
	filter := socketFilter()
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]} //nolint:gosec // a dozen instructions
	//nolint:gosec // the kernel copies the program at the pointer
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program))); errno != 0 {
		return fmt.Errorf("the system call filter was not installed: %w", errno)
	}
	return nil
}
