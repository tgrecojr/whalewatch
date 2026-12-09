package scanning

import (
	"path"
	"slices"
	"strings"
)

// strayNUL is Syft failing to parse an ELF package note that a NUL follows.
const strayNUL = `unable to unmarshal ELF package notes payload: invalid character '\x00' after top-level value`

// dotNetOnLinux are the PE machine types of .NET libraries precompiled for Linux
// on x64 and arm64, which Syft does not recognize.
var dotNetOnLinux = []string{"unrecognized PE machine: 0xfd1d", "unrecognized PE machine: 0xd11d"}

var osPackageTypes = []string{"deb", "rpm", "apk", "alpm"}

// accounting is what the cataloged packages say about the image's files.
type accounting struct {
	owners map[string][]int // files that OS packages list
	dotNet map[string]bool  // files that .NET packages were read from

	rpmDatabases   []string // rpm databases that packages were read from
	emptyDatabases []string // rpm databases shown to hold no package
}

func accountFor(artifacts []syftArtifact) accounting {
	out := accounting{owners: fileOwners(artifacts), dotNet: map[string]bool{}}
	for _, a := range artifacts {
		for _, l := range a.Locations {
			switch {
			case a.Type == "dotnet":
				out.dotNet[l.Path] = true
			case a.Type == "rpm" && isRPMDatabase(l.Path):
				out.rpmDatabases = append(out.rpmDatabases, l.Path)
			}
		}
	}
	return out
}

func isDotNetOnLinux(unknown string) bool {
	return strings.HasPrefix(unknown, "file-executable-cataloger:") &&
		slices.ContainsFunc(dotNetOnLinux, func(machine string) bool { return strings.HasSuffix(unknown, machine) })
}

// falseAlarm reports whether a Syft error on a file leaves nothing unexamined.
// unknowns holds every error on that file.
//
// @spec SCAN-CAT-007, SCAN-CAT-008, SCAN-CAT-010
func falseAlarm(file, unknown string, unknowns []string, known accounting) bool {
	cataloger, message, _ := strings.Cut(unknown, ":")
	switch cataloger {
	case "rpm-db-cataloger":
		// An empty database beside the one that was read declares no package.
		return unknown == undeterminedRPM && slices.Contains(known.emptyDatabases, file) &&
			slices.ContainsFunc(known.rpmDatabases, func(read string) bool { return read != file })
	case "dpkg-db-cataloger":
		// A checksum list declares no package.
		return path.Dir(file) == "/var/lib/dpkg/status.d" && strings.HasSuffix(file, ".md5sums")
	case "linux-kernel-cataloger":
		// A settings file, not a kernel.
		return file == "/etc/sysconfig/kernel"
	case "elf-binary-package-cataloger":
		// The owning OS package accounts for the file.
		return len(known.owners[file]) > 0 && strings.Contains(message, strayNUL)
	case "file-executable-cataloger":
		// The .NET package accounts for the file.
		return known.dotNet[file] && isDotNetOnLinux(unknown)
	case "cargo-auditable-binary-cataloger":
		// Such a library is not a Rust program.
		return known.dotNet[file] && strings.HasSuffix(message, "unknown file format") &&
			slices.ContainsFunc(unknowns, isDotNetOnLinux)
	}
	return false
}
