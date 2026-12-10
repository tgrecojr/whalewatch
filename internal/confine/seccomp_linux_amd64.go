package confine

import "golang.org/x/sys/unix"

// nativeArch is the system call table the filter's numbers are of.
const nativeArch = unix.AUDIT_ARCH_X86_64

// highestNative is the highest system call number of that table. Above it are
// the x32 table's, which name the same calls by other numbers.
const highestNative = 0x3fffffff
