package snapshot

import (
	"fmt"
	"syscall"
)

// Filesystem types that are not local, by the magic number statfs reports: the
// network, cluster, and FUSE filesystems, on which a lock may not exclude and a
// rename may not be atomic.
//
// @spec DIST-SYNC-020
var remoteFilesystems = map[int64]string{
	0x6969: "nfs", 0xff534d42: "cifs", 0x517b: "smb", 0xfe534d42: "smb2", 0x65735546: "fuse", 0x00c36400: "ceph",
	0x0bd00bd0: "lustre", 0x01161970: "gfs2", 0x7461636f: "ocfs2", 0x5346414f: "afs", 0x73757245: "coda",
	0x6b414653: "afs", 0x01021997: "9p",
	// virtiofs is a FUSE filesystem and reports FUSE's number.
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
