package result

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

type advice struct {
	retry      Retry
	suggestion string
}

// gapAdvice is the gap table of the design.
//
// @spec RESULT-COMP-003
var gapAdvice = map[GapCode]advice{
	GapImagePullFailed:        {RetryMaySucceed, "Retry; if it persists, check the reference and registry access."},
	GapImageLimitExceeded:     {RetryWillNotHelp, "Reduce the image, or ask the operator about the limit."},
	GapImageFormatUnsupported: {RetryWillNotHelp, "Publish the image in a supported format."},
	GapCatalogFailed:          {RetryMaySucceed, "Retry; if it persists, report it to the operator."},
	GapCatalogIncomplete:      {RetryWillNotHelp, "Fix or remove the unreadable item and rebuild."},
	GapNoPackagesCataloged:    {RetryWillNotHelp, "Include package metadata in the image."},
	GapNoPackagesChecked:      {RetryWillNotHelp, "Include package metadata for the software the image runs."},
	GapOSUnidentified:         {RetryWillNotHelp, "Keep the distribution release file in the image."},
	GapOSPackagesUnreadable:   {RetryWillNotHelp, "Keep an intact package database in the image."},
	GapOSMismatch:             {RetryWillNotHelp, "Keep release files that agree and that every scanner reads."},
	GapOSEndOfLife:            {RetryWillNotHelp, "Rebuild on a supported release."},
	GapOSUnsupported:          {RetryAfterPlatformUpdate, "Use a supported base image, or wait for data covering this one."},
	GapOSSupportUnconfirmed:   {RetryAfterPlatformUpdate, "Use a supported base image, or wait for data confirming this one."},
	GapPackageVersionUnknown:  {RetryWillNotHelp, "Add version metadata to the listed packages and rebuild."},
	GapPackagesUnmatched:      {RetryAfterPlatformUpdate, "Wait for data or a scanner covering these package types."},
	GapScannerFailed:          {RetryMaySucceed, "Retry; if it persists, report it to the operator."},
	GapScannerTimeout:         {RetryMaySucceed, "Retry; if it persists, report the image to the operator."},
	GapDatabaseStale:          {RetryAfterPlatformUpdate, "Retry once the operator has refreshed the databases."},
	GapDatabaseUnverified:     {RetryAfterPlatformUpdate, "Retry once the operator has published databases whose build times are known."},
	GapScanTimeout:            {RetryMaySucceed, "Retry; if it persists, report the image to the operator."},
	GapInternalError:          {RetryMaySucceed, "Retry; if it persists, report it to the operator."},
	GapResultTooLarge:         {RetryWillNotHelp, "Read the findings from the scanners directly, or scan a smaller image."},
}

// TooLarge is the gap of a result that is stored without its findings because
// it was too large to store; findings is how many are left out.
//
// @spec RESULT-GAP-027
func TooLarge(findings int) Gap {
	a := gapAdvice[GapResultTooLarge]
	return Gap{
		Code:      GapResultTooLarge,
		Component: "result_store",
		Detail: fmt.Sprintf(
			"the result was too large to store, so its %d findings and the lists of its gaps are left out; the counts given are of what was left out", findings),
		Retry:      a.retry,
		Suggestion: a.suggestion,
	}
}

// Bounds on everything in a result but its findings.
//
// @spec RESULT-DOC-019
const (
	listLimit   = 50
	textLimit   = 250
	detailLimit = 1000
)

// clip cuts text longer than limit characters, ending it in an ellipsis.
func clip(text string, limit int) string {
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	return string(runes[:limit-1]) + "…"
}

// first gives the leading entries of a sorted list that a result has room for.
func first[T any](list []T) []T {
	return list[:min(len(list), listLimit)]
}

type gapList []Gap

func (l *gapList) add(code GapCode, component, detail string) *Gap {
	a, ok := gapAdvice[code]
	if !ok {
		detail = fmt.Sprintf("unrecognized failure %q: %s", code, detail)
		code, a = GapInternalError, gapAdvice[GapInternalError]
	}
	if detail == "" {
		detail = "no further detail"
	}
	*l = append(*l, Gap{
		Code: code, Component: clip(component, textLimit), Detail: clip(detail, detailLimit),
		Retry: a.retry, Suggestion: a.suggestion,
	})
	return &(*l)[len(*l)-1]
}

func (l gapList) has(code GapCode) bool {
	return slices.ContainsFunc(l, func(g Gap) bool { return g.Code == code })
}

// assessCompleteness lists every gap; a scan is complete only when there is none.
//
// @spec RESULT-COMP-001, RESULT-COMP-002, RESULT-COMP-004, RESULT-DOC-015
// @spec RESULT-GAP-001, RESULT-GAP-002, RESULT-GAP-003, RESULT-GAP-018
func assessCompleteness(in Input, system OperatingSystem, sbom map[identity]bool) Completeness {
	gaps := gapList{}
	for _, f := range in.Failures {
		gaps.add(f.Code, f.Component, f.Detail)
	}
	exemptions := catalogGaps(&gaps, in, sbom)
	osGaps(&gaps, in, system)
	configurationGaps(&gaps, in)
	adapterGaps(&gaps, in)
	databaseGaps(&gaps, in)

	slices.SortFunc(gaps, func(a, b Gap) int {
		return cmp.Or(cmp.Compare(a.Code, b.Code), cmp.Compare(a.Component, b.Component),
			cmp.Compare(a.PackageType, b.PackageType), cmp.Compare(a.Detail, b.Detail))
	})
	status := Complete
	if len(gaps) > 0 {
		status = Incomplete
	}
	return Completeness{Status: status, Gaps: gaps, ExemptionCount: len(exemptions), Exemptions: first(exemptions)}
}

// vouches reports whether an adapter's word on coverage and support counts.
//
// @spec RESULT-COMP-016
func vouches(a AdapterReport) bool {
	return a.Status == StatusSucceeded && a.ClaimsCoverage
}

// coverageKnown reports whether every adapter able to establish coverage did
// run. Otherwise missing coverage only follows from that adapter's own gap.
//
// @spec RESULT-COMP-009
func coverageKnown(adapters []AdapterReport) bool {
	for _, a := range adapters {
		if a.ClaimsCoverage && a.Status != StatusSucceeded {
			return false
		}
	}
	return true
}

// coveredPackages indexes the identities that an adapter able to say so covers.
func coveredPackages(adapters []AdapterReport) map[identity]bool {
	covered := map[identity]bool{}
	for _, a := range adapters {
		if !vouches(a) {
			continue
		}
		for _, p := range a.Packages {
			if p.Covered {
				for _, id := range identities(p.Package) {
					covered[id] = true
				}
			}
		}
	}
	return covered
}

func comparePackages(a, b PackageRef) int {
	return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Location, b.Location),
		cmp.Compare(a.Type, b.Type), cmp.Compare(a.Architecture, b.Architecture), cmp.Compare(a.PURL, b.PURL))
}

// catalogGaps covers what the cataloger saw and returns the exempt packages.
//
// @spec RESULT-GAP-004, RESULT-GAP-005, RESULT-GAP-006, RESULT-GAP-007, RESULT-GAP-008
// @spec RESULT-GAP-013, RESULT-GAP-014, RESULT-GAP-019, RESULT-GAP-020, RESULT-GAP-022
// @spec RESULT-GAP-026, RESULT-COMP-007, RESULT-COMP-013
func catalogGaps(gaps *gapList, in Input, sbom map[identity]bool) []Exemption {
	exemptions := []Exemption{}
	c := in.Cataloger
	switch c.Status {
	case StatusSucceeded:
	case StatusFailed:
		gaps.add(GapCatalogFailed, "syft", "no SBOM was produced")
		return exemptions
	default:
		if len(in.Failures) == 0 {
			gaps.add(GapInternalError, "syft", "the cataloger did not run and nothing explains why")
		}
		return exemptions
	}

	if len(c.Unread) > 0 {
		items := make([]UnreadPath, 0, len(c.Unread))
		for _, u := range c.Unread {
			items = append(items, UnreadPath{Path: clip(u.Path, textLimit), Reason: clip(u.Reason, textLimit)})
		}
		slices.SortFunc(items, func(a, b UnreadPath) int {
			return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Reason, b.Reason))
		})
		g := gaps.add(GapCatalogIncomplete, "syft", fmt.Sprintf("%d items could not be read", len(items)))
		g.ItemCount, g.Items = len(items), first(items)
	}
	if len(c.Packages) == 0 {
		gaps.add(GapNoPackagesCataloged, "syft", "the SBOM lists no packages")
	}
	if c.OS.Family == "" && c.OS.HasPackageDB {
		gaps.add(GapOSUnidentified, "syft", "an OS package database exists but the distribution is unknown")
	}
	if c.OS.Family != "" && (!c.OS.HasPackageDB || !c.OS.PackageDBReadable) {
		gaps.add(GapOSPackagesUnreadable, "syft", "the OS package database is missing or unreadable")
	}

	covered := coveredPackages(in.Adapters)
	unversioned := map[string][]PackageRef{}
	unmatched := map[string][]PackageRef{}
	counted := 0
	for _, p := range c.Packages {
		for _, id := range identities(p) {
			named := packageRef(p, id)
			reason := exemption(p, id, covered)
			if reason == "" {
				counted++
			}
			switch {
			case reason != "":
				exemptions = append(exemptions, Exemption{Reason: reason, PackageRef: named})
			case versionUnknown(p.Version):
				unversioned[p.Type] = append(unversioned[p.Type], named)
			case sbom[id] && !covered[id]:
				unmatched[p.Type] = append(unmatched[p.Type], named)
			}
		}
	}
	if len(c.Packages) > 0 && counted == 0 {
		gaps.add(GapNoPackagesChecked, "syft", "every cataloged package is exempt, so none was checked")
	}
	packageGaps(gaps, GapPackageVersionUnknown, "packages have no known version", unversioned)
	if coverageKnown(in.Adapters) {
		packageGaps(gaps, GapPackagesUnmatched, "packages are covered by no scanner", unmatched)
	}

	slices.SortFunc(exemptions, func(a, b Exemption) int {
		return cmp.Or(comparePackages(a.PackageRef, b.PackageRef), cmp.Compare(a.Reason, b.Reason))
	})
	return exemptions
}

// packageGaps adds one gap per package type, counting every affected package.
func packageGaps(gaps *gapList, code GapCode, what string, byType map[string][]PackageRef) {
	for typ, packages := range byType {
		slices.SortFunc(packages, comparePackages)
		g := gaps.add(code, "syft", fmt.Sprintf("%d %s %s", len(packages), typ, what))
		g.PackageType, g.PackageCount, g.Packages = typ, len(packages), first(packages)
	}
}

// sameRelease compares only the dot-separated components both releases state.
func sameRelease(a, b string) bool {
	if a == "" || b == "" {
		return true
	}
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	n := min(len(as), len(bs))
	return slices.Equal(as[:n], bs[:n])
}

// @spec RESULT-GAP-009, RESULT-GAP-010, RESULT-GAP-011, RESULT-GAP-012, RESULT-GAP-019, RESULT-GAP-021
func osGaps(gaps *gapList, in Input, system OperatingSystem) {
	if c := in.Cataloger; c.Status == StatusSucceeded && c.OS.Family != "" {
		for _, a := range in.Adapters {
			switch {
			case a.Status != StatusSucceeded:
			case a.OS.Family == "":
				gaps.add(GapOSMismatch, a.Scanner, fmt.Sprintf("%s saw no operating system; the cataloger saw %s %s",
					a.Scanner, c.OS.Family, c.OS.Release))
			case !strings.EqualFold(a.OS.Family, c.OS.Family) || !sameRelease(a.OS.Release, c.OS.Release):
				gaps.add(GapOSMismatch, a.Scanner, fmt.Sprintf("%s saw %s %s; the cataloger saw %s %s",
					a.Scanner, a.OS.Family, a.OS.Release, c.OS.Family, c.OS.Release))
			}
		}
	}

	if reports(in.Adapters, SupportEndOfLife) {
		gaps.add(GapOSEndOfLife, "os", "the operating system release is end-of-life")
		return
	}
	hasOS := system.Status == osIdentified || system.Status == osUnidentified
	if !hasOS || !coverageKnown(in.Adapters) || reports(in.Adapters, SupportSupported) {
		return
	}
	if reports(in.Adapters, SupportUnsupported) {
		gaps.add(GapOSUnsupported, "os", "no vulnerability data covers this operating system release")
		return
	}
	gaps.add(GapOSSupportUnconfirmed, "os", "no scanner confirmed support for this operating system release")
}

// configurationGaps checks the reports against the adapters that are configured,
// and that what ran had a snapshot to run against.
//
// @spec RESULT-GAP-024, RESULT-GAP-025
func configurationGaps(gaps *gapList, in Input) {
	if len(in.Configured) == 0 {
		gaps.add(GapInternalError, "merger", "no scanner adapter is configured")
	}
	reported := map[string]int{}
	for _, a := range in.Adapters {
		reported[a.Scanner]++
	}
	for _, name := range sortedUnique(in.Configured) {
		switch n := reported[name]; {
		case n == 0:
			gaps.add(GapInternalError, name, "the configured adapter gave no report")
		case n > 1:
			gaps.add(GapInternalError, name, fmt.Sprintf("the adapter gave %d reports", n))
		}
	}
	for name := range reported {
		if !slices.Contains(in.Configured, name) {
			gaps.add(GapInternalError, name, "a report came from an adapter that is not configured")
		}
	}

	ran := in.Cataloger.Status != StatusNotRun && in.Cataloger.Status != ""
	for _, a := range in.Adapters {
		ran = ran || a.Status != StatusNotRun
	}
	if ran && in.SnapshotID == "" {
		gaps.add(GapInternalError, "snapshot", "a scan step ran and no snapshot was pinned")
	}
}

// @spec RESULT-GAP-015, RESULT-GAP-016, RESULT-GAP-018, RESULT-COMP-010, RESULT-VULN-012
func adapterGaps(gaps *gapList, in Input) {
	explained := len(in.Failures) > 0 || in.Cataloger.Status == StatusFailed
	for _, a := range in.Adapters {
		switch a.Status {
		case StatusSucceeded:
			if n := unnamed(a.Findings); n > 0 {
				gaps.add(GapInternalError, a.Scanner, fmt.Sprintf("%d findings have no vulnerability ID", n))
			}
		case StatusFailed:
			gaps.add(GapScannerFailed, a.Scanner, a.Detail)
		case StatusTimedOut:
			if a.Timeout != TimeoutScan {
				gaps.add(GapScannerTimeout, a.Scanner, a.Detail)
			} else if !gaps.has(GapScanTimeout) {
				gaps.add(GapScanTimeout, "scan", a.Detail)
			}
		case StatusNotRun:
			if !explained {
				gaps.add(GapInternalError, a.Scanner, "the adapter did not run and nothing explains why")
			}
		default:
			gaps.add(GapInternalError, a.Scanner, fmt.Sprintf("unrecognized adapter status %q", a.Status))
		}
	}
}

// verified reports whether a database's age can be established at all.
func verified(built, start time.Time) bool {
	return !built.IsZero() && !start.IsZero() && !built.After(start)
}

// stale reports whether a database is anything but known to be fresh.
func stale(built, start time.Time, maxAge time.Duration) bool {
	return !verified(built, start) || start.Sub(built) > maxAge
}

// @spec RESULT-GAP-017, RESULT-GAP-023
func databaseGaps(gaps *gapList, in Input) {
	for _, a := range in.Adapters {
		if a.Status == StatusSucceeded && len(a.Databases) == 0 {
			gaps.add(GapDatabaseUnverified, a.Scanner, "the adapter declared no database")
		}
		for _, d := range a.Databases {
			switch {
			case d.BuiltAt.IsZero():
				gaps.add(GapDatabaseUnverified, d.Name, "the database has no known build time")
			case in.StartedAt.IsZero():
				gaps.add(GapDatabaseUnverified, d.Name, "the scan start is not known")
			case d.BuiltAt.After(in.StartedAt):
				gaps.add(GapDatabaseUnverified, d.Name, "built "+d.BuiltAt.UTC().Format(time.RFC3339)+", after the scan started")
			case stale(d.BuiltAt, in.StartedAt, in.MaxDatabaseAge):
				gaps.add(GapDatabaseStale, d.Name, "built "+d.BuiltAt.UTC().Format(time.RFC3339))
			}
		}
	}
}
