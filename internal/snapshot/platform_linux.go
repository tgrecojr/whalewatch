package snapshot

import (
	"fmt"
	"syscall"
)

// Filesystem types that are not local: NFS, CIFS, SMB, FUSE, and Ceph.
var remoteFilesystems = map[int64]string{
	0x6969: "nfs", 0xff534d42: "cifs", 0x517b: "smb", 0xfe534d42: "smb2", 0x65735546: "fuse", 0x00c36400: "ceph",
}

func localFilesystem(dir string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return err
	}
	if name, bad := remoteFilesystems[int64(st.Type)]; bad { //nolint:gosec // a filesystem magic number
		return fmt.Errorf("%s is on a %s filesystem", dir, name)
	}
	return nil
}
