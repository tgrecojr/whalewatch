package result

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"
)

const unknown = "UNKNOWN"

// OS package types are identified by architecture rather than location.
func isOSType(t string) bool {
	switch t {
	case "deb", "rpm", "apk", "alpm":
		return true
	}
	return false
}

// @spec RESULT-COMP-006
func versionUnknown(v string) bool {
	return v == "" || v == unknown || v == "(devel)"
}

// architectures maps the spellings of one architecture to one.
var architectures = map[string]string{
	"x86_64": "amd64", "x86-64": "amd64",
	"aarch64": "arm64",
	"i486":    "i386", "i586": "i386", "i686": "i386", "x86": "i386", "386": "i386",
	"ppc64el": "ppc64le",
}

// @spec RESULT-PKG-011
func normalizeArch(arch string) string {
	arch = strings.ToLower(strings.TrimSpace(arch))
	if mapped, ok := architectures[arch]; ok {
		return mapped
	}
	return arch
}

// packageRef names a package, at the identity id, in a result.
//
// @spec RESULT-DOC-018, RESULT-DOC-019
func packageRef(p Package, id identity) PackageRef {
	ref := PackageRef{
		Type:       clip(cmp.Or(id.typ, unknown), textLimit),
		Name:       clip(cmp.Or(id.name, unknown), textLimit),
		Version:    clip(cmp.Or(p.Version, unknown), textLimit),
		Location:   cmp.Or(id.location, unknown),
		PURLStatus: "NOT_REPORTED",
	}
	if locations := cleanLocations(p.Locations); id.location == "" && len(locations) > 0 {
		ref.Location = locations[0].Path
	}
	ref.Location = clip(ref.Location, textLimit)
	if isOSType(p.Type) {
		ref.Architecture = clip(cmp.Or(normalizeArch(p.Arch), unknown), textLimit)
	}
	if p.PURL != "" {
		ref.PURLStatus, ref.PURL = "REPORTED", clip(p.PURL, textLimit)
	}
	return ref
}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// @spec RESULT-PKG-002
func normalizeName(typ, name string) string {
	switch typ {
	case "pypi":
		return pypiSeparators.ReplaceAllString(strings.ToLower(name), "-")
	case "maven":
		return strings.ReplaceAll(name, "/", ":")
	}
	return name
}

// @spec RESULT-PKG-003, RESULT-PKG-004
func normalizeVersion(typ, version string) string {
	switch {
	case isOSType(typ):
		return strings.TrimPrefix(version, "0:")
	case typ == "golang":
		return strings.TrimPrefix(version, "v")
	}
	return version
}

// cleanPath makes a path absolute and normalized, including the parts after
// each "!" that lead into an archive.
//
// @spec RESULT-PKG-006
func cleanPath(p string) string {
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "!")
	for i, part := range parts {
		parts[i] = path.Clean("/" + part)
		if i > 0 {
			parts[i] = strings.TrimPrefix(parts[i], "/")
		}
	}
	return strings.Join(parts, "!")
}

// cleanLocations returns the distinct locations that name a path, in order.
func cleanLocations(locations []Location) []Location {
	out := []Location{}
	for _, l := range locations {
		if l.Path != "" {
			out = append(out, Location{Path: cleanPath(l.Path), LayerDigest: l.LayerDigest})
		}
	}
	// A known layer sorts ahead of an unknown one so that it is the one kept.
	slices.SortFunc(out, func(a, b Location) int {
		return cmp.Or(
			cmp.Compare(a.Path, b.Path),
			cmp.Compare(boolRank(a.LayerDigest == ""), boolRank(b.LayerDigest == "")),
			cmp.Compare(a.LayerDigest, b.LayerDigest),
		)
	})
	return slices.CompactFunc(out, func(a, b Location) bool { return a.Path == b.Path })
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// identity is what makes two package records the same package. Location is empty
// for OS package types.
//
// @spec RESULT-PKG-001, RESULT-PKG-005
type identity struct {
	typ, name, version, location string
}

// identities gives one identity per location a location-bound package has.
func identities(p Package) []identity {
	base := identity{typ: p.Type, name: normalizeName(p.Type, p.Name), version: normalizeVersion(p.Type, p.Version)}
	locations := cleanLocations(p.Locations)
	if isOSType(p.Type) || len(locations) == 0 {
		return []identity{base}
	}
	out := make([]identity, 0, len(locations))
	for _, l := range locations {
		base.location = l.Path
		out = append(out, base)
	}
	return out
}

// catalogedPackages indexes the identities listed in the SBOM.
func catalogedPackages(c CatalogerReport) map[identity]bool {
	out := map[identity]bool{}
	if c.Status != StatusSucceeded {
		return out
	}
	for _, p := range c.Packages {
		for _, id := range identities(p) {
			out[id] = true
		}
	}
	return out
}

// exemption is why a package, at the identity id, is left out of the version and
// coverage conditions, or "" when it is not.
//
// @spec RESULT-COMP-007, RESULT-COMP-008, RESULT-COMP-011, RESULT-COMP-012, RESULT-COMP-014, RESULT-COMP-015
func exemption(p Package, id identity, covered map[identity]bool) string {
	if p.Type == "golang" && p.GoMainModule && versionUnknown(p.Version) {
		return "GO_MAIN_MODULE"
	}
	// A mark matters only where the package would otherwise raise a gap.
	if p.Mark == "" || (covered[id] && !versionUnknown(p.Version)) {
		return ""
	}
	switch p.Mark {
	case ExemptionWindowsBinary:
		return string(p.Mark)
	case ExemptionOSPackageFile, ExemptionJavaRuntimeFile:
		if p.Type == "maven" && p.AccountedBy != nil &&
			slices.ContainsFunc(identities(*p.AccountedBy), func(owner identity) bool { return covered[owner] }) {
			return string(p.Mark)
		}
	}
	return ""
}
