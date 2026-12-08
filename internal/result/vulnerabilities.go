package result

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
)

// record is one raw finding narrowed to one CVE and one package identity.
type record struct {
	scanner string
	raw     RawFinding
	pkg     identity
	cve     string // empty until a single CVE is established
	// ids may link records and map to CVEs; aliases are only ever listed.
	ids     []string
	aliases []string
}

// groupKey is a package group: the records that may be merged with one another.
type groupKey struct {
	pkg     identity
	scanner string // set only when a required part is missing
	arch    string // set only when architecture separates groups
}

type findingKey struct {
	group groupKey
	vuln  string
}

func isCVE(id string) bool  { return strings.HasPrefix(id, "CVE-") }
func isGHSA(id string) bool { return strings.HasPrefix(id, "GHSA-") }

func sortedUnique(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	out = slices.Compact(out)
	return slices.DeleteFunc(out, func(s string) bool { return s == "" })
}

// records expands the raw findings of every successful adapter: one record per
// covered CVE and per location of a location-bound package.
//
// @spec RESULT-VULN-002, RESULT-PKG-007
func records(adapters []AdapterReport) []*record {
	var out []*record
	for _, a := range adapters {
		if a.Status != StatusSucceeded {
			continue
		}
		for _, raw := range a.Findings {
			for _, id := range identities(raw.Package) {
				covered := sortedUnique(raw.CoveredCVEs)
				if len(covered) > 1 {
					advisories := append([]string{raw.ReportedID}, raw.AdvisoryIDs...)
					for _, cve := range covered {
						out = append(out, &record{scanner: a.Scanner, raw: raw, pkg: id, cve: cve, aliases: advisories})
					}
					continue
				}
				out = append(out, singleRecord(a.Scanner, raw, id, covered))
			}
		}
	}
	return out
}

// singleRecord builds the record for a raw finding that is not a batch advisory.
func singleRecord(scanner string, raw RawFinding, pkg identity, covered []string) *record {
	all := sortedUnique(slices.Concat([]string{raw.ReportedID}, raw.EquivalentIDs, covered))
	r := &record{scanner: scanner, raw: raw, pkg: pkg, aliases: slices.Concat(all, raw.AdvisoryIDs)}

	var cves []string
	for _, id := range all {
		switch {
		case isCVE(id):
			cves = append(cves, id)
		case !slices.Contains(raw.AdvisoryIDs, id):
			r.ids = append(r.ids, id)
		}
	}
	switch {
	case isCVE(raw.ReportedID):
		r.cve = raw.ReportedID
	case len(cves) == 1:
		r.cve = cves[0]
	}
	// Remember every CVE this record declares so the mapping can see ambiguity.
	r.ids = append(r.ids, cves...)
	return r
}

// cveMapping maps each non-CVE ID to the CVEs declared equivalent to it anywhere
// in the scan.
func cveMapping(recs []*record) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, r := range recs {
		var cves []string
		if isCVE(r.raw.ReportedID) {
			cves = []string{r.raw.ReportedID}
		} else {
			for _, id := range r.ids {
				if isCVE(id) {
					cves = append(cves, id)
				}
			}
		}
		for _, id := range r.ids {
			if isCVE(id) {
				continue
			}
			for _, cve := range cves {
				if out[id] == nil {
					out[id] = map[string]bool{}
				}
				out[id][cve] = true
			}
		}
	}
	return out
}

// resolveCVEs gives a record without a CVE the one its unambiguous IDs map to.
//
// @spec RESULT-VULN-004, RESULT-VULN-006
func resolveCVEs(recs []*record, mapping map[string]map[string]bool) {
	for _, r := range recs {
		if r.cve != "" || len(mapping[r.raw.ReportedID]) > 1 {
			continue
		}
		found := map[string]bool{}
		for _, id := range r.ids {
			if len(mapping[id]) == 1 {
				for cve := range mapping[id] {
					found[cve] = true
				}
			}
		}
		if len(found) == 1 {
			for cve := range found {
				r.cve = cve
			}
		}
	}
}

// groups assigns each record to its package group.
//
// @spec RESULT-PKG-008, RESULT-PKG-009, RESULT-PKG-010, RESULT-VULN-001
func groups(recs []*record) map[*record]groupKey {
	base := func(r *record) groupKey {
		k := groupKey{pkg: r.pkg}
		missingLocation := !isOSType(r.pkg.typ) && r.pkg.location == ""
		if r.pkg.name == "" || versionUnknown(r.pkg.version) || missingLocation {
			k.scanner = r.scanner
		}
		return k
	}
	arches := map[groupKey]map[string]bool{}
	for _, r := range recs {
		if isOSType(r.pkg.typ) && r.raw.Package.Arch != "" {
			k := base(r)
			if arches[k] == nil {
				arches[k] = map[string]bool{}
			}
			arches[k][r.raw.Package.Arch] = true
		}
	}
	out := map[*record]groupKey{}
	for _, r := range recs {
		k := base(r)
		if len(arches[k]) > 1 {
			k.arch = r.raw.Package.Arch
		}
		out[r] = k
	}
	return out
}

// canonicalIDs names each record's vulnerability. Records without a CVE that
// share an unambiguous ID within a package group take one name.
//
// @spec RESULT-VULN-005, RESULT-VULN-007, RESULT-VULN-008, RESULT-VULN-009, RESULT-VULN-010
func canonicalIDs(recs []*record, group map[*record]groupKey, mapping map[string]map[string]bool) map[*record]string {
	parent := map[*record]*record{}
	var root func(*record) *record
	root = func(r *record) *record {
		if parent[r] == nil {
			return r
		}
		parent[r] = root(parent[r])
		return parent[r]
	}

	seen := map[findingKey]*record{}
	for _, r := range recs {
		if r.cve != "" {
			continue
		}
		for _, id := range r.ids {
			if isCVE(id) || len(mapping[id]) > 1 {
				continue
			}
			k := findingKey{group[r], id}
			other, ok := seen[k]
			if !ok {
				seen[k] = r
				continue
			}
			if a, b := root(r), root(other); a != b {
				parent[a] = b
			}
		}
	}

	ghsa := map[*record]string{}
	lowest := map[*record]string{}
	lower := func(m map[*record]string, k *record, id string) {
		if id != "" && (m[k] == "" || id < m[k]) {
			m[k] = id
		}
	}
	for _, r := range recs {
		if r.cve != "" {
			continue
		}
		top := root(r)
		lower(lowest, top, r.raw.ReportedID)
		for _, id := range r.ids {
			if isGHSA(id) && len(mapping[id]) <= 1 {
				lower(ghsa, top, id)
			}
		}
		if isGHSA(r.raw.ReportedID) {
			lower(ghsa, top, r.raw.ReportedID)
		}
	}

	out := map[*record]string{}
	for _, r := range recs {
		top := root(r)
		out[r] = cmp.Or(r.cve, ghsa[top], lowest[top])
	}
	return out
}

// vulnerabilityFindings merges the records into findings in their stated order.
//
// @spec RESULT-VULN-003, RESULT-FIND-001, RESULT-FIND-016, RESULT-FIND-017, RESULT-FIND-018
func vulnerabilityFindings(in Input, sbom map[identity]bool) []Finding {
	recs := records(in.Adapters)
	mapping := cveMapping(recs)
	resolveCVEs(recs, mapping)
	group := groups(recs)
	canonical := canonicalIDs(recs, group, mapping)

	merged := map[findingKey][]*record{}
	for _, r := range recs {
		k := findingKey{group[r], canonical[r]}
		merged[k] = append(merged[k], r)
	}

	type entry struct {
		key     findingKey
		finding Finding
	}
	entries := make([]entry, 0, len(merged))
	for k, rs := range merged {
		entries = append(entries, entry{k, buildFinding(k, rs, in.Cataloger.Status == StatusSucceeded, sbom)})
	}
	slices.SortFunc(entries, func(a, b entry) int {
		return cmp.Or(
			cmp.Compare(a.key.vuln, b.key.vuln),
			cmp.Compare(a.key.group.pkg.typ, b.key.group.pkg.typ),
			cmp.Compare(a.key.group.pkg.name, b.key.group.pkg.name),
			cmp.Compare(a.key.group.pkg.version, b.key.group.pkg.version),
			cmp.Compare(a.key.group.pkg.location, b.key.group.pkg.location),
			cmp.Compare(a.finding.ID, b.finding.ID),
		)
	})
	out := make([]Finding, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.finding)
	}
	return out
}

// findingID hashes the parts that identify a finding.
//
// @spec RESULT-FIND-015, RESULT-EOL-005
func findingID(parts ...string) string {
	// Marshaling a slice of strings cannot fail.
	encoded, _ := json.Marshal(parts)
	sum := sha256.Sum256(encoded)
	return "f_" + hex.EncodeToString(sum[:16])
}

// @spec RESULT-FIND-012, RESULT-FIND-013, RESULT-FIND-014, RESULT-VULN-009
func buildFinding(k findingKey, rs []*record, haveSBOM bool, sbom map[identity]bool) Finding {
	pkg := k.group.pkg

	var aliases, purls []string
	var locations []Location
	for _, r := range rs {
		for _, id := range r.aliases {
			if id != k.vuln {
				aliases = append(aliases, id)
			}
		}
		purls = append(purls, r.raw.Package.PURL)
		if isOSType(pkg.typ) {
			locations = append(locations, r.raw.Package.Locations...)
		}
	}
	if !isOSType(pkg.typ) && pkg.location != "" {
		for _, r := range rs {
			for _, l := range r.raw.Package.Locations {
				if cleanPath(l.Path) == pkg.location {
					locations = append(locations, l)
				}
			}
		}
	}

	paths := []FindingPath{}
	for _, l := range cleanLocations(locations) {
		layer := Layer{Status: unknown}
		if l.LayerDigest != "" {
			layer = Layer{Status: "KNOWN", Digest: l.LayerDigest}
		}
		paths = append(paths, FindingPath{Path: l.Path, Layer: layer})
	}
	locationStatus := "REPORTED"
	if len(paths) == 0 {
		locationStatus = "NOT_REPORTED"
	}

	membership := "NO_SBOM"
	if haveSBOM {
		membership = "ABSENT"
		if sbom[pkg] {
			membership = "PRESENT"
		}
	}

	purl := "pkg:" + pkg.typ + "/" + strings.ReplaceAll(pkg.name, ":", "/") + "@" + pkg.version
	if reported := sortedUnique(purls); len(reported) > 0 {
		purl = reported[0]
	}

	listed := sortedUnique(aliases)
	if listed == nil {
		listed = []string{}
	}

	return Finding{
		ID:             findingID(pkg.typ, pkg.name, pkg.version, pkg.location, k.group.arch, k.vuln, k.group.scanner),
		Type:           TypeVulnerability,
		Vulnerability:  &Vulnerability{ID: k.vuln, Aliases: listed},
		Package:        &FindingPackage{Type: pkg.typ, Name: pkg.name, Version: pkg.version, PURL: purl, SBOM: membership},
		LocationStatus: locationStatus,
		Locations:      &paths,
		EPSS:           selectEPSS(rs),
		KnownExploited: knownExploited(rs),
		Sources:        sources(rs),
	}
}
