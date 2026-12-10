package confine

import "golang.org/x/sys/unix"

// nativeArch is the system call table the filter's numbers are of.
const nativeArch = unix.AUDIT_ARCH_AARCH64

// highestNative is the highest system call number of that table: it has no
// second table sharing its architecture.
const highestNative = 0xffffffff
