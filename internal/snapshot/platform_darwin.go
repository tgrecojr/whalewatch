package snapshot

import (
	"fmt"
	"syscall"
)

func localFilesystem(dir string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return err
	}
	var name []byte
	for _, c := range st.Fstypename {
		if c == 0 {
			break
		}
		name = append(name, byte(c))
	}
	switch string(name) {
	case "nfs", "smbfs", "afpfs", "webdav", "osxfuse", "macfuse", "fuse":
		return fmt.Errorf("%s is on a %s filesystem", dir, name)
	}
	return nil
}
