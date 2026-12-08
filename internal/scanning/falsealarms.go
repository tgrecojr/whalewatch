package scanning

import (
	"encoding/json"
	"path"
	"slices"
	"strings"
)

// strayNUL is Syft failing to parse an ELF package note that a NUL follows.
const strayNUL = `unable to unmarshal ELF package notes payload: invalid character '\x00' after top-level value`

var osPackageTypes = []string{"deb", "rpm", "apk", "alpm"}

// ownedFiles are the files that cataloged OS packages list.
func ownedFiles(artifacts []syftArtifact) map[string]bool {
	owned := map[string]bool{}
	for _, a := range artifacts {
		if !slices.Contains(osPackageTypes, a.Type) {
			continue
		}
		var metadata struct {
			Files []struct {
				Path string `json:"path"`
			} `json:"files"`
		}
		// A list of an unexpected shape owns nothing, so its errors are reported.
		_ = json.Unmarshal(a.Metadata, &metadata)
		for _, f := range metadata.Files {
			owned[f.Path] = true
		}
	}
	return owned
}

// falseAlarm reports whether a Syft error on a file leaves nothing unexamined.
//
// @spec SCAN-CAT-007
func falseAlarm(file, unknown string, owned map[string]bool) bool {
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
		return owned[file] && strings.Contains(message, strayNUL)
	}
	return false
}
