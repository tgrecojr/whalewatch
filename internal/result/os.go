package result

import "cmp"

// Operating system statuses in a result.
const (
	osIdentified    = "IDENTIFIED"
	osNotPresent    = "NOT_PRESENT"
	osUnidentified  = "UNIDENTIFIED"
	osNotDetermined = "NOT_DETERMINED"
)

// operatingSystem takes the release from the cataloger, else from the first
// successful adapter by scanner name that identified one.
//
// @spec RESULT-DOC-003, RESULT-DOC-004, RESULT-SUPP-008
func operatingSystem(in Input) OperatingSystem {
	cataloged := in.Cataloger.Status == StatusSucceeded
	var family, release string
	if cataloged && in.Cataloger.OS.Family != "" {
		family, release = in.Cataloger.OS.Family, in.Cataloger.OS.Release
	} else {
		for _, a := range in.Adapters {
			if a.Status == StatusSucceeded && a.OS.Family != "" {
				family, release = a.OS.Family, a.OS.Release
				break
			}
		}
	}

	switch {
	case family != "":
		return OperatingSystem{Status: osIdentified, Family: family, Version: cmp.Or(release, unknown), Support: support(in.Adapters)}
	case !cataloged:
		return OperatingSystem{Status: osNotDetermined, Support: SupportNotDetermined}
	case in.Cataloger.OS.HasPackageDB || in.Cataloger.OS.HasReleaseFile:
		return OperatingSystem{Status: osUnidentified, Support: support(in.Adapters)}
	default:
		return OperatingSystem{Status: osNotPresent, Support: SupportNotApplicable}
	}
}

// reports says whether an adapter whose word counts states the support value:
// any successful adapter for end of life, and otherwise one that claims coverage.
//
// @spec RESULT-COMP-016
func reports(adapters []AdapterReport, s Support) bool {
	for _, a := range adapters {
		if a.Status == StatusSucceeded && a.OS.Support == s && (s == SupportEndOfLife || a.ClaimsCoverage) {
			return true
		}
	}
	return false
}

func support(adapters []AdapterReport) Support {
	for _, s := range []Support{SupportEndOfLife, SupportSupported, SupportUnsupported} {
		if reports(adapters, s) {
			return s
		}
	}
	return SupportUnconfirmed
}

// endOfLifeFinding is the HIGH finding for an end-of-life operating system.
//
// @spec RESULT-EOL-001, RESULT-EOL-002, RESULT-EOL-003, RESULT-EOL-004
func endOfLifeFinding(in Input, system OperatingSystem) (Finding, bool) {
	var sources []Source
	end := EndOfLife{Status: unknown}
	for _, a := range in.Adapters {
		if a.Status != StatusSucceeded || a.OS.Support != SupportEndOfLife {
			continue
		}
		sources = append(sources, Source{Scanner: a.Scanner, Severity: "HIGH", SeverityAssignedBy: "whalewatch"})
		if end.Date == "" && a.OS.EOLDate != "" {
			end = EndOfLife{Status: "KNOWN", Date: a.OS.EOLDate}
		}
	}
	if len(sources) == 0 {
		return Finding{}, false
	}
	return Finding{
		ID:              findingID(TypeOSEndOfLife, system.Family, system.Version),
		Type:            TypeOSEndOfLife,
		OperatingSystem: &OSRelease{Family: system.Family, Version: system.Version},
		EndOfLife:       &end,
		Sources:         sources,
	}, true
}
