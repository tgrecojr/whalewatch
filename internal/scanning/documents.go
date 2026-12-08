package scanning

import (
	"strings"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// layerDigests maps a layer's diff ID to the digest the image manifest gives it.
type layerDigests map[string]string

// catalog is what one Syft document says.
type catalog struct {
	packages        []result.Package
	byID            map[string]result.Package // keyed by Syft's artifact ID
	unread          []result.UnreadItem
	located         map[string]bool // files some package was read from
	artifacts       []syftArtifact  // as Syft gave them, in the packages' order
	ids             []string        // each package's artifact ID, in the same order
	jenkins         map[string]bool // the artifacts that are Jenkins plugins
	cpes            map[string][]string
	family, release string
}

// trivyReport is what one Trivy document says.
type trivyReport struct {
	os       result.AdapterOS
	packages []result.ExaminedPackage
	findings []result.RawFinding
}

// knownVersion gives "" for the ways a tool says it has no version.
func knownVersion(version string) string {
	if version == "UNKNOWN" {
		return ""
	}
	return version
}

// javaExtensions are the file name endings treated as Java archives.
var javaExtensions = []string{
	".jar", ".war", ".ear", ".par", ".sar", ".nar", ".jpi", ".hpi", ".kar", ".lpkg", ".rar", ".far",
}

func isJavaArchive(name string) bool {
	lower := strings.ToLower(name)
	for _, extension := range javaExtensions {
		if strings.HasSuffix(lower, extension) {
			return true
		}
	}
	return false
}
