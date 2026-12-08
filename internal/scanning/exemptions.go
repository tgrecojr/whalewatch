package scanning

import (
	"encoding/json"
	"path"
	"slices"
	"strings"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// readImageOS reads the operating system an image's configuration states.
func readImageOS(layout string) (string, error) {
	_, config, err := readImage(layout)
	return config.OS, err
}

// markExemptions gives the cataloged packages, marking those that may be exempt
// from coverage. unconfirmed names the Java artifacts of unconfirmed identity,
// and imageOS is the operating system the image's configuration states.
//
// @spec SCAN-EXM-001, SCAN-EXM-002, SCAN-EXM-003, SCAN-EXM-004, RESULT-INPUT-014
func markExemptions(cat catalog, unconfirmed []string, imageOS string) []result.Package {
	owners := fileOwners(cat.artifacts)
	runtimes := javaRuntimes(cat.artifacts)
	out := slices.Clone(cat.packages)
	for i, a := range cat.artifacts {
		accountedBy := func(owner int) *result.Package {
			p := cat.packages[owner]
			return &p
		}
		if a.FoundBy == "pe-binary-package-cataloger" && imageOS == "linux" {
			out[i].Mark = result.ExemptionWindowsBinary
			continue
		}
		files, direct := directFiles(a)
		if !direct || !slices.Contains(unconfirmed, a.ID) {
			continue
		}
		if owner, ok := commonOwner(files, owners); ok {
			out[i].Mark, out[i].AccountedBy = result.ExemptionOSPackageFile, accountedBy(owner)
		} else if runtime, ok := commonOwner(files, runtimeOwners(files, runtimes)); ok {
			out[i].Mark, out[i].AccountedBy = result.ExemptionJavaRuntimeFile, accountedBy(runtime)
		}
	}
	return out
}

// directFiles gives an artifact's locations when each is a file of the image
// itself, not something read from inside an archive.
func directFiles(a syftArtifact) ([]string, bool) {
	var metadata struct {
		VirtualPath string `json:"virtualPath"`
	}
	_ = json.Unmarshal(a.Metadata, &metadata)
	// A library merged into an archive is told apart only by its virtual path.
	if strings.Contains(metadata.VirtualPath, ":") {
		return nil, false
	}
	var files []string
	for _, l := range a.Locations {
		if strings.Contains(l.AccessPath, "!") {
			return nil, false
		}
		files = append(files, l.Path)
	}
	return files, len(files) > 0
}

// commonOwner is the package, by its position, that accounts for every file.
func commonOwner(files []string, owners map[string][]int) (int, bool) {
	for _, owner := range owners[files[0]] {
		if !slices.ContainsFunc(files, func(f string) bool { return !slices.Contains(owners[f], owner) }) {
			return owner, true
		}
	}
	return 0, false
}

// fileOwners maps each file that cataloged OS packages list to those packages.
func fileOwners(artifacts []syftArtifact) map[string][]int {
	owners := map[string][]int{}
	for i, a := range artifacts {
		if !slices.Contains(osPackageTypes, a.Type) {
			continue
		}
		var metadata struct {
			Files []struct {
				Path string `json:"path"`
			} `json:"files"`
		}
		// A list of an unexpected shape owns nothing.
		_ = json.Unmarshal(a.Metadata, &metadata)
		for _, f := range metadata.Files {
			owners[f.Path] = append(owners[f.Path], i)
		}
	}
	return owners
}

// javaRuntimes maps each cataloged Java runtime, by its position, to the folders
// holding its libraries.
func javaRuntimes(artifacts []syftArtifact) map[int][]string {
	runtimes := map[int][]string{}
	for i, a := range artifacts {
		if a.FoundBy != "java-jvm-cataloger" {
			continue
		}
		for _, l := range a.Locations {
			if path.Base(l.Path) == "release" {
				home := path.Dir(l.Path)
				runtimes[i] = append(runtimes[i], path.Join(home, "lib")+"/", path.Join(home, "jre", "lib")+"/")
			}
		}
	}
	return runtimes
}

// runtimeOwners maps each file to the runtimes whose libraries it is among.
func runtimeOwners(files []string, runtimes map[int][]string) map[string][]int {
	owners := map[string][]int{}
	for _, file := range files {
		for runtime, folders := range runtimes {
			if slices.ContainsFunc(folders, func(folder string) bool { return strings.HasPrefix(file, folder) }) {
				owners[file] = append(owners[file], runtime)
			}
		}
		slices.Sort(owners[file])
	}
	return owners
}
