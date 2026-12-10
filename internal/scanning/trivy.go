package scanning

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/tgrecojr/whalewatch/internal/result"
)

type trivyJSON struct {
	ArtifactType string `json:"ArtifactType"`
	Metadata     struct {
		DiffIDs []string `json:"DiffIDs"`
		OS      struct {
			Family string `json:"Family"`
			Name   string `json:"Name"`
			EOSL   bool   `json:"EOSL"`
		} `json:"OS"`
	} `json:"Metadata"`
	Results []trivyResultJSON `json:"Results"`
}

type trivyResultJSON struct {
	Class           string               `json:"Class"`
	Type            string               `json:"Type"`
	Target          string               `json:"Target"`
	Packages        []trivyPackageJSON   `json:"Packages"`
	Vulnerabilities []trivyVulnerability `json:"Vulnerabilities"`
}

type trivyIdentifier struct {
	PURL string `json:"PURL"`
	UID  string `json:"UID"`
}

type trivyLayer struct {
	Digest string `json:"Digest"`
	DiffID string `json:"DiffID"`
}

type trivyPackageJSON struct {
	Name       string          `json:"Name"`
	Version    string          `json:"Version"`
	Release    string          `json:"Release"`
	Epoch      int             `json:"Epoch"`
	Arch       string          `json:"Arch"`
	FilePath   string          `json:"FilePath"`
	Identifier trivyIdentifier `json:"Identifier"`
	Layer      trivyLayer      `json:"Layer"`
}

type trivyVulnerability struct {
	VulnerabilityID  string          `json:"VulnerabilityID"`
	VendorIDs        []string        `json:"VendorIDs"`
	PkgName          string          `json:"PkgName"`
	PkgPath          string          `json:"PkgPath"`
	PkgIdentifier    trivyIdentifier `json:"PkgIdentifier"`
	InstalledVersion string          `json:"InstalledVersion"`
	FixedVersion     string          `json:"FixedVersion"`
	Status           string          `json:"Status"`
	Severity         string          `json:"Severity"`
	Title            string          `json:"Title"`
	PrimaryURL       string          `json:"PrimaryURL"`
	Layer            trivyLayer      `json:"Layer"`
	CVSS             map[string]struct {
		V2Vector  string  `json:"V2Vector"`
		V2Score   float64 `json:"V2Score"`
		V3Vector  string  `json:"V3Vector"`
		V3Score   float64 `json:"V3Score"`
		V40Vector string  `json:"V40Vector"`
		V40Score  float64 `json:"V40Score"`
	} `json:"CVSS"`
}

// trivyTypes translates Trivy's language package types. Any other keeps its own
// name.
var trivyTypes = map[string]string{
	"jar": "maven", "node-pkg": "npm", "python-pkg": "pypi", "gemspec": "gem", "dotnet-core": "nuget",
	"composer-vendor": "composer", "gobinary": "golang", "rustbinary": "cargo",
}

// trivyFamilies maps Trivy's operating system names to os-release IDs.
var trivyFamilies = map[string]string{
	"redhat": "rhel", "alma": "almalinux", "oracle": "ol", "amazon": "amzn", "cbl-mariner": "mariner",
}

// trivyOSTypes gives the package type of each operating system family Trivy
// names. A family it lacks keeps its own name, so that its packages are never
// taken for another distribution's.
//
// @spec SCAN-XLAT-015
var trivyOSTypes = map[string]string{
	"debian": "deb", "ubuntu": "deb",
	"alpine": "apk", "wolfi": "apk", "chainguard": "apk",
	"arch":   "alpm",
	"redhat": "rpm", "centos": "rpm", "rocky": "rpm", "alma": "rpm", "oracle": "rpm", "amazon": "rpm",
	"fedora": "rpm", "sles": "rpm", "opensuse": "rpm", "opensuse-leap": "rpm", "opensuse-tumbleweed": "rpm",
	"photon": "rpm", "cbl-mariner": "rpm", "azurelinux": "rpm",
}

// trivyFixStates maps Trivy's statuses to the result's fix states.
//
// @spec RESULT-FIND-006, RESULT-FIND-007, RESULT-ADAPT-010, SCAN-XLAT-016
var trivyFixStates = map[string]string{
	"fixed": result.FixFixed, "affected": result.FixNotFixed, "fix_deferred": result.FixNotFixed,
	"will_not_fix": result.FixWontFix, "end_of_life": result.FixWontFix,
	"unknown": result.FixUnknown, "under_investigation": result.FixUnknown,
}

// trivyEvidence checks that Trivy's output shows it read this image: a
// container image with exactly the layers of the image's configuration. For an
// image with no operating system and no package, nothing else shows it.
//
// @spec SCAN-JUDGE-007
func trivyEvidence(data []byte, diffIDs []string) error {
	var document trivyJSON
	if err := json.Unmarshal(data, &document); err != nil {
		return err
	}
	if document.ArtifactType != "container_image" {
		return errors.New("trivy does not state that it read a container image")
	}
	if len(diffIDs) == 0 || !slices.Equal(document.Metadata.DiffIDs, diffIDs) {
		return errors.New("trivy does not state the layers of the image it was given")
	}
	return nil
}

// targetIsPath holds the result types whose target names the declaring file.
var targetIsPath = []string{"dotnet-core", "composer-vendor", "gobinary"}

// trivyReader turns one document's entries into the merger's form.
type trivyReader struct {
	layers layerDigests
	// spellings maps a cataloger location without its "!" to the location.
	spellings map[string]string
}

// readTrivy reads Trivy's JSON. The cataloger report supplies only the spelling
// of locations and the facts about the operating system.
//
// @spec SCAN-TRIVY-002, SCAN-TRIVY-003, SCAN-TRIVY-004, SCAN-XLAT-011, SCAN-FIELD-005
// @spec RESULT-ADAPT-003, RESULT-ADAPT-009, RESULT-SUPP-005, RESULT-SUPP-007, SCAN-JUDGE-008
func readTrivy(data []byte, cataloger result.CatalogerReport, layers layerDigests) (trivyReport, error) {
	var document trivyJSON
	if err := json.Unmarshal(data, &document); err != nil {
		return trivyReport{}, err
	}
	reader := trivyReader{layers: layers, spellings: spellings(cataloger.Packages)}
	out := trivyReport{os: trivyOS(document, cataloger)}
	for _, r := range document.Results {
		byUID := map[string]result.Package{}
		for _, entry := range r.Packages {
			p := reader.identity(r, entry)
			out.packages = append(out.packages, result.ExaminedPackage{Package: p})
			if entry.Identifier.UID != "" {
				byUID[entry.Identifier.UID] = p
			}
		}
		for _, v := range r.Vulnerabilities {
			if strings.TrimSpace(v.VulnerabilityID) == "" {
				return trivyReport{}, errors.New("a vulnerability has no ID")
			}
			if v.Status == "not_affected" {
				continue
			}
			p, listed := byUID[v.PkgIdentifier.UID]
			if !listed {
				p = reader.unlisted(r, v)
			}
			out.findings = append(out.findings, v.finding(p))
		}
	}
	return out, nil
}

// trivyOS is the operating system as Trivy saw it.
//
// @spec SCAN-XLAT-008, SCAN-XLAT-009, SCAN-XLAT-013, SCAN-FIELD-006, SCAN-FIELD-007
func trivyOS(document trivyJSON, cataloger result.CatalogerReport) result.AdapterOS {
	detected := document.Metadata.OS
	release, _, _ := strings.Cut(detected.Name, " ")
	out := result.AdapterOS{Family: detected.Family, Release: release, Support: result.SupportUnknown}
	if mapped, ok := trivyFamilies[detected.Family]; ok {
		out.Family = mapped
	}
	// Trivy calls Scientific Linux Red Hat.
	if detected.Family == "redhat" && cataloger.OS.Family == "scientific" {
		out.Family = "scientific"
	}
	seen := cataloger.OS
	switch {
	case detected.EOSL:
		out.Support = result.SupportEndOfLife
	case cataloger.Status == result.StatusSucceeded &&
		seen.Family == "" && !seen.HasReleaseFile && !seen.HasPackageDB:
		out.Support = result.SupportNotApplicable
	}
	return out
}

// identity puts a Trivy package into the form the merger compares.
//
// @spec SCAN-XLAT-001, SCAN-XLAT-003, SCAN-XLAT-004, SCAN-XLAT-006, SCAN-XLAT-010
// @spec RESULT-ADAPT-008
func (reader trivyReader) identity(r trivyResultJSON, entry trivyPackageJSON) result.Package {
	p := result.Package{
		Type:    r.packageType(),
		Name:    entry.Name,
		Version: knownVersion(entry.Version),
		Arch:    entry.Arch,
		PURL:    entry.Identifier.PURL,
	}
	if r.Class == "os-pkgs" && p.Version != "" {
		if entry.Epoch > 0 {
			p.Version = strconv.Itoa(entry.Epoch) + ":" + p.Version
		}
		if entry.Release != "" {
			p.Version += "-" + entry.Release
		}
	}
	p.Locations = reader.locations(r, entry.FilePath, entry.Layer)
	return p
}

// unlisted identifies a finding's package from the finding itself.
func (reader trivyReader) unlisted(r trivyResultJSON, v trivyVulnerability) result.Package {
	return result.Package{
		Type:      r.packageType(),
		Name:      v.PkgName,
		Version:   knownVersion(v.InstalledVersion),
		PURL:      v.PkgIdentifier.PURL,
		Locations: reader.locations(r, v.PkgPath, v.Layer),
	}
}

func (r trivyResultJSON) packageType() string {
	if r.Class == "os-pkgs" {
		if typ, ok := trivyOSTypes[r.Type]; ok {
			return typ
		}
		return r.Type
	}
	if translated, ok := trivyTypes[r.Type]; ok {
		return translated
	}
	return r.Type
}

func (reader trivyReader) locations(r trivyResultJSON, path string, layer trivyLayer) []result.Location {
	if path == "" && slices.Contains(targetIsPath, r.Type) {
		path = r.Target
	}
	if path == "" {
		return nil
	}
	return []result.Location{{
		Path:        reader.spell("/" + strings.TrimPrefix(path, "/")),
		LayerDigest: reader.layer(layer),
	}}
}

// layer gives the manifest's digest, or nothing.
func (reader trivyReader) layer(l trivyLayer) string {
	if digest, ok := reader.layers[l.DiffID]; ok {
		return digest
	}
	if l.Digest != "" && slices.Contains(slices.Collect(maps.Values(reader.layers)), l.Digest) {
		return l.Digest
	}
	return ""
}

func spellings(packages []result.Package) map[string]string {
	var all []string
	for _, p := range packages {
		for _, l := range p.Locations {
			all = append(all, l.Path)
		}
	}
	// Sorted, so that the choice between two spellings does not vary.
	slices.Sort(all)
	out := map[string]string{}
	for _, path := range all {
		stripped := strings.ReplaceAll(path, "!", "")
		if _, taken := out[stripped]; !taken {
			out[stripped] = path
		}
	}
	return out
}

// spell writes a Trivy path, which marks no archive boundaries, the way the
// cataloger does.
//
// @spec SCAN-XLAT-007, SCAN-XLAT-014
func (reader trivyReader) spell(path string) string {
	if known, ok := reader.spellings[path]; ok {
		return known
	}
	if strings.HasSuffix(path, ".egg") {
		inside := path + "/EGG-INFO/PKG-INFO"
		if known, ok := reader.spellings[inside]; ok && known == path+"!/EGG-INFO/PKG-INFO" {
			return known
		}
	}
	segments := strings.Split(path, "/")
	for i := range len(segments) - 1 {
		if isJavaArchive(segments[i]) {
			segments[i] += "!"
		}
	}
	return strings.Join(segments, "/")
}

func (v trivyVulnerability) finding(p result.Package) result.RawFinding {
	out := result.RawFinding{
		ReportedID:  v.VulnerabilityID,
		AdvisoryIDs: v.VendorIDs,
		Package:     p,
		Severity:    v.Severity,
		FixState:    fixState(trivyFixStates, v.Status),
		FixReported: v.Status,
		Title:       v.Title,
		URL:         v.PrimaryURL,
		KEV:         result.KEVNotConsulted,
	}
	for _, version := range strings.Split(v.FixedVersion, ",") {
		if version = strings.TrimSpace(version); version != "" {
			out.FixVersions = append(out.FixVersions, version)
		}
	}
	add := func(version, vector string, score float64, provider string) {
		if vector != "" || score != 0 {
			out.CVSS = append(out.CVSS, result.CVSS{Version: version, Score: score, Vector: vector, Provider: provider})
		}
	}
	for _, provider := range slices.Sorted(maps.Keys(v.CVSS)) {
		rating := v.CVSS[provider]
		add("2.0", rating.V2Vector, rating.V2Score, provider)
		// The vector states whether this is 3.0 or 3.1.
		version := "3.1"
		if strings.HasPrefix(rating.V3Vector, "CVSS:3.0/") {
			version = "3.0"
		}
		add(version, rating.V3Vector, rating.V3Score, provider)
		add("4.0", rating.V40Vector, rating.V40Score, provider)
	}
	return out
}
