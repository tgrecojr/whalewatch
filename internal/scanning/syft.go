package scanning

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/tgrecojr/whalewatch/internal/result"
)

type syftJSON struct {
	Distro struct {
		ID        string `json:"id"`
		VersionID string `json:"versionID"`
	} `json:"distro"`
	Files []struct {
		Location struct {
			Path string `json:"path"`
		} `json:"location"`
		Unknowns []string `json:"unknowns"`
	} `json:"files"`
	Artifacts []syftArtifact `json:"artifacts"`
}

type syftArtifact struct {
	ID        string `json:"id"`
	FoundBy   string `json:"foundBy"`
	Type      string `json:"type"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl"`
	Locations []struct {
		Path        string            `json:"path"`
		AccessPath  string            `json:"accessPath"`
		LayerID     string            `json:"layerID"`
		Annotations map[string]string `json:"annotations"`
	} `json:"locations"`
	Metadata json.RawMessage `json:"metadata"`
	CPEs     []struct {
		CPE string `json:"cpe"`
	} `json:"cpes"`
}

// syftMetadata is the part of an artifact's metadata used here. Its shape
// differs by ecosystem.
type syftMetadata struct {
	Architecture  string `json:"architecture"`
	MainModule    string `json:"mainModule"`
	PomProperties struct {
		GroupID string `json:"groupId"`
	} `json:"pomProperties"`
	PomProject struct {
		GroupID string `json:"groupId"`
	} `json:"pomProject"`
}

// purlTypes translates Syft's package types. Any other keeps its own name.
var purlTypes = map[string]string{
	"java-archive": "maven", "jenkins-plugin": "maven", "python": "pypi", "go-module": "golang",
	"php-composer": "composer", "dotnet": "nuget", "rust-crate": "cargo", "dart-pub": "pub",
	"binary": "generic",
}

// decodeSyft decodes Syft's JSON, which can be hundreds of megabytes, the one
// time the report needs it decoded.
//
// @spec SCAN-CAT-012
func decodeSyft(data []byte) (syftJSON, error) {
	var document syftJSON
	err := json.Unmarshal(data, &document)
	return document, err
}

// noPackageLabel is how Syft's labeler marks a file it read and found nothing in.
const noPackageLabel = "unknowns-labeler"

// nothingIdentified reports whether an unknown is Syft's own label for a file in
// which no package was identified. The same words inside another cataloger's
// error, which can quote a file's name, are an error.
func nothingIdentified(unknown string) bool {
	name, said, found := strings.Cut(unknown, ":")
	return found && name == noPackageLabel && strings.HasPrefix(strings.TrimSpace(said), "no package identified")
}

// readSyft builds the catalog from Syft's document.
//
// @spec SCAN-CAT-002, SCAN-CAT-004, SCAN-CAT-012
// @spec RESULT-INPUT-003, RESULT-INPUT-005, RESULT-INPUT-006
func readSyft(ctx context.Context, document syftJSON, layers layerDigests, emptyDatabases ...string) (catalog, error) {
	out := catalog{
		byID:    map[string]result.Package{},
		located: map[string]bool{},
		jenkins: map[string]bool{},
		cpes:    map[string][]string{},

		artifacts: document.Artifacts,
		family:    document.Distro.ID,
		release:   document.Distro.VersionID,
	}
	for _, artifact := range document.Artifacts {
		p := artifact.identity(layers)
		out.packages = append(out.packages, p)
		out.byID[artifact.ID] = p
		out.ids = append(out.ids, artifact.ID)
		if artifact.Type == "jenkins-plugin" {
			out.jenkins[artifact.ID] = true
		}
		for _, c := range artifact.CPEs {
			out.cpes[artifact.ID] = append(out.cpes[artifact.ID], c.CPE)
		}
		for _, l := range artifact.Locations {
			// Something read from inside an archive was read from the archive.
			outer, _, _ := strings.Cut(l.AccessPath, "!")
			out.located[l.Path], out.located[l.AccessPath], out.located[outer] = true, true, true
		}
	}
	known := accountFor(document.Artifacts)
	known.emptyDatabases = emptyDatabases
	seen := map[result.UnreadItem]bool{}
	for i, file := range document.Files {
		// An image can hold millions of files, and the scan's time may be up.
		if i%4096 == 0 && ctx.Err() != nil {
			return catalog{}, ctx.Err()
		}
		for _, unknown := range file.Unknowns {
			if nothingIdentified(unknown) || falseAlarm(file.Location.Path, unknown, file.Unknowns, known) {
				continue
			}
			item := result.UnreadItem{Path: file.Location.Path, Reason: unreadReason(unknown)}
			if !seen[item] {
				seen[item] = true
				out.unread = append(out.unread, item)
			}
		}
	}
	return out, nil
}

// unreadReason keeps only the cataloger's name: the rest of Syft's message can
// quote the file.
func unreadReason(unknown string) string {
	name, _, found := strings.Cut(unknown, ":")
	if !found || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		name = "syft"
	}
	return name + " could not read it"
}

// identity puts a Syft artifact into the form the merger compares.
//
// @spec SCAN-XLAT-001, SCAN-XLAT-002, SCAN-XLAT-003, SCAN-XLAT-004
// @spec SCAN-XLAT-005, SCAN-XLAT-010, SCAN-CAT-003
// @spec RESULT-ADAPT-008
func (a syftArtifact) identity(layers layerDigests) result.Package {
	var metadata syftMetadata
	// A field of an unexpected kind leaves that field empty and the rest filled.
	_ = json.Unmarshal(a.Metadata, &metadata)

	p := result.Package{
		Type:    a.Type,
		Name:    a.Name,
		Version: knownVersion(a.Version),
		Arch:    metadata.Architecture,
		PURL:    a.PURL,
	}
	if translated, ok := purlTypes[a.Type]; ok {
		p.Type = translated
	}
	switch p.Type {
	case "maven":
		group := metadata.PomProperties.GroupID
		if group == "" {
			group = metadata.PomProject.GroupID
		}
		if group == "" {
			group = mavenGroup(a.PURL)
		}
		if group != "" {
			p.Name = group + ":" + a.Name
		}
	case "golang":
		p.GoMainModule = metadata.MainModule != "" && a.Name == metadata.MainModule
		if a.Name == "stdlib" {
			p.Version = strings.TrimPrefix(p.Version, "go")
		}
	}

	primary := false
	for _, l := range a.Locations {
		primary = primary || l.Annotations["evidence"] == "primary"
	}
	for _, l := range a.Locations {
		if primary && l.Annotations["evidence"] != "primary" {
			continue
		}
		// The access path names a file inside an archive; the path only the archive.
		path := l.AccessPath
		if path == "" {
			path = l.Path
		}
		p.Locations = append(p.Locations, result.Location{Path: path, LayerDigest: layers[l.LayerID]})
	}
	return p
}

// mavenGroup is the namespace of a Maven package URL.
func mavenGroup(purl string) string {
	rest, found := strings.CutPrefix(purl, "pkg:maven/")
	if !found {
		return ""
	}
	rest, _, _ = strings.Cut(rest, "?")
	rest, _, _ = strings.Cut(rest, "@")
	group, _, found := strings.Cut(rest, "/")
	if !found {
		return ""
	}
	if unescaped, err := url.PathUnescape(group); err == nil {
		return unescaped
	}
	return group
}
