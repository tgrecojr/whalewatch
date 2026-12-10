package scanning

import (
	"os"
	"syscall"
	"time"
)

// changeTime is when a file's content or attributes last changed, which, unlike
// its modification time, a program cannot set.
func changeTime(info os.FileInfo) time.Time {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return time.Unix(st.Ctimespec.Unix())
	}
	return time.Time{}
}
