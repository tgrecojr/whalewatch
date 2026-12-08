package scanning

import (
	"path"
	"strings"
)

// strayNUL is Syft failing to parse an ELF package note that a NUL follows.
const strayNUL = `unable to unmarshal ELF package notes payload: invalid character '\x00' after top-level value`

var osPackageTypes = []string{"deb", "rpm", "apk", "alpm"}

// falseAlarm reports whether a Syft error on a file leaves nothing unexamined.
//
// @spec SCAN-CAT-007
func falseAlarm(file, unknown string, owners map[string][]int) bool {
	cataloger, message, _ := strings.Cut(unknown, ":")
	switch cataloger {
	case "dpkg-db-cataloger":
		// A checksum list declares no package.
		return path.Dir(file) == "/var/lib/dpkg/status.d" && strings.HasSuffix(file, ".md5sums")
	case "linux-kernel-cataloger":
		// A settings file, not a kernel.
		return file == "/etc/sysconfig/kernel"
	case "elf-binary-package-cataloger":
		// The owning OS package accounts for the file.
		return len(owners[file]) > 0 && strings.Contains(message, strayNUL)
	}
	return false
}
