package scanning

import (
	"path"
	"slices"
	"strings"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// distroTypes holds the distributions in the support table, with the type of
// each one's packages.
var distroTypes = map[string]string{
	"debian": "deb", "ubuntu": "deb",
	"alpine": "apk", "wolfi": "apk", "chainguard": "apk",
	"arch": "alpm",
	"rhel": "rpm", "centos": "rpm", "rocky": "rpm", "almalinux": "rpm", "scientific": "rpm",
	"fedora": "rpm", "amzn": "rpm", "ol": "rpm", "photon": "rpm", "azurelinux": "rpm",
	"mariner": "rpm", "sles": "rpm",
}

var releaseFiles = []string{
	"/etc/os-release", "/usr/lib/os-release", "/etc/lsb-release", "/etc/debian_version", "/etc/alpine-release",
	"/etc/redhat-release", "/etc/centos-release", "/etc/system-release", "/etc/arch-release",
}

const pacmanLocal = "/var/lib/pacman/local"

// packageDatabases lists the OS package database files in the image, under both
// the name looked for and the name its links lead to.
func packageDatabases(x fileIndex) []string {
	candidates := []string{"/var/lib/dpkg/status", "/lib/apk/db/installed", "/usr/lib/apk/db/installed"}
	for _, name := range x.names("/var/lib/dpkg/status.d") {
		// Checksum lists sit beside the entries.
		if !strings.HasSuffix(name, ".md5sums") {
			candidates = append(candidates, "/var/lib/dpkg/status.d/"+name)
		}
	}
	for _, dir := range []string{"/var/lib/rpm", "/usr/lib/sysimage/rpm"} {
		for _, name := range []string{"Packages", "Packages.db", "rpmdb.sqlite"} {
			candidates = append(candidates, dir+"/"+name)
		}
	}
	for _, name := range x.names(pacmanLocal) {
		candidates = append(candidates, pacmanLocal+"/"+name+"/desc")
	}
	var found []string
	for _, candidate := range candidates {
		if n, real, ok := x.resolve(candidate); ok && n.kind == kindFile {
			found = append(found, candidate, real)
		}
	}
	return found
}

// operatingSystem is what the image says about its operating system.
//
// @spec SCAN-IDX-003, SCAN-IDX-004, SCAN-IDX-005, SCAN-CAT-002
func operatingSystem(x fileIndex, cat catalog) result.CatalogerOS {
	databases := packageDatabases(x)
	hasType := func(types ...string) bool {
		return slices.ContainsFunc(cat.packages, func(p result.Package) bool { return slices.Contains(types, p.Type) })
	}
	out := result.CatalogerOS{
		Family:         cat.family,
		Release:        cat.release,
		HasReleaseFile: slices.ContainsFunc(releaseFiles, x.isFile),
		HasPackageDB:   len(databases) > 0 || hasType("deb", "rpm", "apk", "alpm"),
	}
	broken := slices.ContainsFunc(cat.unread, func(item result.UnreadItem) bool {
		return slices.Contains(databases, item.Path)
	})
	expected, inTable := distroTypes[cat.family]
	out.PackageDBReadable = out.HasPackageDB && !broken && (!inTable || hasType(expected))
	return out
}

// yieldsPackages reports whether a file of this name is one that holds a package,
// so that silence about it means it was not read.
func yieldsPackages(name string) bool {
	dir, base := path.Split(name)
	dir = strings.TrimSuffix(dir, "/")
	switch {
	case strings.HasSuffix(base, ".gemspec"):
		return strings.Contains(dir+"/", "/specifications/")
	case base == "METADATA":
		return strings.HasSuffix(dir, ".dist-info")
	case base == "PKG-INFO":
		return strings.HasSuffix(dir, ".egg-info")
	case base == "desc":
		return path.Dir(dir) == pacmanLocal
	case strings.HasSuffix(base, ".egg-info"), strings.HasSuffix(base, ".egg"):
		return true
	}
	return isJavaArchive(base)
}

// skippedFiles are the files Syft left without a package or an error.
//
// @spec SCAN-IDX-006
func skippedFiles(x fileIndex, cat catalog) []result.UnreadItem {
	reported := map[string]bool{}
	for _, item := range cat.unread {
		reported[item.Path] = true
	}
	var out []result.UnreadItem
	for _, name := range x.files() {
		if yieldsPackages(name) && !cat.located[name] && !reported[name] {
			out = append(out, result.UnreadItem{Path: name, Reason: "no package was read from it"})
		}
	}
	return out
}
