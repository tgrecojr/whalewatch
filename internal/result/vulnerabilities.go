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
	// ids are the non-CVE IDs the finding declares to be this vulnerability, and
	// cves the CVEs it declares them equivalent to. Aliases are only ever listed.
	ids     []string
	cves    []string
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

// scheme is the part of an ID that says whose it is.
func scheme(id string) string {
	name, _, _ := strings.Cut(id, "-")
	return name
}

func sortedUnique(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	out = slices.Compact(out)
	return slices.DeleteFunc(out, func(s string) bool { return s == "" })
}

// unnamed counts the raw findings that have no reported ID.
func unnamed(findings []RawFinding) int {
	n := 0
	for _, f := range findings {
		if strings.TrimSpace(f.ReportedID) == "" {
			n++
		}
	}
	return n
}

// records expands the raw findings of every successful adapter: one record per
// covered CVE and per location of a location-bound package. A finding with no
// reported ID cannot be named and yields none.
//
// @spec RESULT-VULN-002, RESULT-VULN-012, RESULT-PKG-007, RESULT-DOC-021
func records(adapters []AdapterReport) []*record {
	var out []*record
	for _, a := range adapters {
		if a.Status != StatusSucceeded {
			continue
		}
		for _, raw := range a.Findings {
			if strings.TrimSpace(raw.ReportedID) == "" {
				continue
			}
			for _, id := range identities(raw.Package) {
				covered := sortedUnique(raw.CoveredCVEs)
				if len(covered) > 1 {
					others := append([]string{raw.ReportedID}, raw.AdvisoryIDs...)
					for _, cve := range covered {
						out = append(out, &record{scanner: a.Scanner, raw: raw, pkg: id, cve: cve, aliases: others})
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

	for _, id := range all {
		switch {
		case isCVE(id):
			r.cves = append(r.cves, id)
		case !slices.Contains(raw.AdvisoryIDs, id):
			r.ids = append(r.ids, id)
		}
	}
	switch {
	case isCVE(raw.ReportedID):
		r.cve, r.cves = raw.ReportedID, []string{raw.ReportedID}
	case len(r.cves) == 1:
		r.cve = r.cves[0]
	}
	return r
}

// ties are the sets of non-CVE IDs that raw findings anywhere in the scan
// declare equivalent to one another, however long the chain between two of them.
type ties struct {
	parent map[string]string
	cves   map[string]map[string]bool // by the set's root
	doubt  map[string]bool            // sets holding two IDs of one scheme
	ghsa   map[string]string          // the set's lowest GHSA ID
}

func (t *ties) root(id string) string {
	p, ok := t.parent[id]
	if !ok || p == id {
		return id
	}
	t.parent[id] = t.root(p)
	return t.parent[id]
}

// tie works out the sets for a scan's records.
//
// @spec RESULT-VULN-004, RESULT-VULN-006, RESULT-VULN-011
func tie(recs []*record) *ties {
	t := &ties{parent: map[string]string{}, cves: map[string]map[string]bool{}, doubt: map[string]bool{}, ghsa: map[string]string{}}
	for _, r := range recs {
		for _, id := range r.ids {
			if _, ok := t.parent[id]; !ok {
				t.parent[id] = id
			}
			if a, b := t.root(id), t.root(r.ids[0]); a != b {
				// The lower root wins so that the outcome does not depend on order.
				t.parent[max(a, b)] = min(a, b)
			}
		}
	}
	for _, r := range recs {
		if len(r.ids) == 0 {
			continue
		}
		top := t.root(r.ids[0])
		for _, cve := range r.cves {
			if t.cves[top] == nil {
				t.cves[top] = map[string]bool{}
			}
			t.cves[top][cve] = true
		}
	}
	schemes := map[string]map[string]bool{}
	for id := range t.parent {
		top := t.root(id)
		if schemes[top] == nil {
			schemes[top] = map[string]bool{}
		}
		if schemes[top][scheme(id)] {
			t.doubt[top] = true
		}
		schemes[top][scheme(id)] = true
		if isGHSA(id) && (t.ghsa[top] == "" || id < t.ghsa[top]) {
			t.ghsa[top] = id
		}
	}
	return t
}

// set gives the root of the set a record's IDs are in, and whether the set can
// be relied on: one that reaches two CVEs, or holds two IDs of one scheme, cannot.
func (t *ties) set(r *record) (string, bool) {
	if len(r.ids) == 0 {
		return "", false
	}
	top := t.root(r.ids[0])
	return top, !t.doubt[top] && len(t.cves[top]) <= 1
}

// resolveCVEs gives a record without a CVE the one its IDs are tied to.
//
// @spec RESULT-VULN-004, RESULT-VULN-006
func resolveCVEs(recs []*record, t *ties) {
	for _, r := range recs {
		if r.cve != "" {
			continue
		}
		if top, sound := t.set(r); sound {
			for cve := range t.cves[top] {
				r.cve = cve
			}
		}
	}
}

// groups assigns each record to its package group.
//
// @spec RESULT-PKG-008, RESULT-PKG-009, RESULT-PKG-010, RESULT-PKG-011, RESULT-VULN-001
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
		if arch := normalizeArch(r.raw.Package.Arch); isOSType(r.pkg.typ) && arch != "" {
			k := base(r)
			if arches[k] == nil {
				arches[k] = map[string]bool{}
			}
			arches[k][arch] = true
		}
	}
	out := map[*record]groupKey{}
	for _, r := range recs {
		k := base(r)
		if len(arches[k]) > 1 {
			k.arch = normalizeArch(r.raw.Package.Arch)
		}
		out[r] = k
	}
	return out
}

// canonicalIDs names each record's vulnerability. Records without a CVE whose
// IDs are tied take one name; where the tie is in doubt each keeps its own.
//
// @spec RESULT-VULN-005, RESULT-VULN-007, RESULT-VULN-008, RESULT-VULN-009, RESULT-VULN-010, RESULT-VULN-011
func canonicalIDs(recs []*record, group map[*record]groupKey, t *ties) map[*record]string {
	type merged struct {
		group groupKey
		set   string
	}
	lowest := map[merged]string{}
	for _, r := range recs {
		if top, sound := t.set(r); r.cve == "" && sound {
			k := merged{group[r], top}
			if lowest[k] == "" || r.raw.ReportedID < lowest[k] {
				lowest[k] = r.raw.ReportedID
			}
		}
	}
	out := map[*record]string{}
	for _, r := range recs {
		top, sound := t.set(r)
		switch {
		case r.cve != "":
			out[r] = r.cve
		case sound:
			out[r] = cmp.Or(t.ghsa[top], lowest[merged{group[r], top}])
		default:
			out[r] = r.raw.ReportedID
		}
	}
	return out
}

// vulnerabilityFindings merges the records into findings in their stated order.
//
// @spec RESULT-VULN-003, RESULT-FIND-001, RESULT-FIND-016, RESULT-FIND-017, RESULT-FIND-018
func vulnerabilityFindings(in Input, sbom map[identity]bool) []Finding {
	recs := records(in.Adapters)
	tied := tie(recs)
	resolveCVEs(recs, tied)
	group := groups(recs)
	canonical := canonicalIDs(recs, group, tied)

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

// @spec RESULT-FIND-012, RESULT-FIND-013, RESULT-FIND-014, RESULT-FIND-019, RESULT-FIND-020, RESULT-VULN-009
func buildFinding(k findingKey, rs []*record, haveSBOM bool, sbom map[identity]bool) Finding {
	pkg := k.group.pkg

	var aliases, purls, arches []string
	var locations []Location
	for _, r := range rs {
		for _, id := range r.aliases {
			if id != k.vuln {
				aliases = append(aliases, id)
			}
		}
		purls = append(purls, r.raw.Package.PURL)
		arches = append(arches, normalizeArch(r.raw.Package.Arch))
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

	affected := &FindingPackage{Type: pkg.typ, Name: pkg.name, Version: pkg.version, PURLStatus: "NOT_REPORTED", SBOM: "NO_SBOM"}
	if haveSBOM {
		affected.SBOM = "ABSENT"
		if sbom[pkg] {
			affected.SBOM = "PRESENT"
		}
	}
	// A package URL is only ever one a tool gave: one built from the parts is
	// not valid for every type.
	if reported := sortedUnique(purls); len(reported) > 0 {
		affected.PURLStatus, affected.PURL = "REPORTED", reported[0]
	}
	if isOSType(pkg.typ) {
		affected.Architecture = unknown
		if stated := sortedUnique(arches); len(stated) == 1 {
			affected.Architecture = stated[0]
		}
	}

	listed := sortedUnique(aliases)
	if listed == nil {
		listed = []string{}
	}

	return Finding{
		ID:             findingID(pkg.typ, pkg.name, pkg.version, pkg.location, k.group.arch, k.vuln, k.group.scanner),
		Type:           TypeVulnerability,
		Vulnerability:  &Vulnerability{ID: k.vuln, Aliases: listed},
		Package:        affected,
		LocationStatus: locationStatus,
		Locations:      &paths,
		EPSS:           selectEPSS(rs),
		KnownExploited: knownExploited(rs),
		Sources:        sources(rs),
	}
}
