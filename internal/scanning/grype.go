package scanning

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/result"
)

type grypeJSON struct {
	// Only matches are findings: ignored matches and alerts are left unread. A
	// document without the list is not one Grype finished.
	Matches *[]grypeMatch `json:"matches"`
}

// grypeStatement is what Grype's output says it read.
type grypeStatement struct {
	Distro struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"distro"`
	Descriptor struct {
		DB struct {
			Status struct {
				Valid bool   `json:"valid"`
				Built string `json:"built"`
			} `json:"status"`
		} `json:"db"`
	} `json:"descriptor"`
}

// grypeEvidence checks that Grype's output shows it matched the cataloger's
// distribution and release against the database the report declares. Grype
// matches nothing for a release it cannot place, and exits as well as ever.
//
// @spec SCAN-JUDGE-005, SCAN-JUDGE-006
func grypeEvidence(data []byte, os result.CatalogerOS, declared result.Database) error {
	var stated grypeStatement
	if err := json.Unmarshal(data, &stated); err != nil {
		return err
	}
	if d, listed := distributions[os.Family]; listed {
		if stated.Distro.Name != d.grype {
			return fmt.Errorf("grype matched the distribution %q, not %q", stated.Distro.Name, d.grype)
		}
		if os.Release != "" && stated.Distro.Version != os.Release {
			return errors.New("grype matched another release than the cataloger gave it")
		}
	}
	status := stated.Descriptor.DB.Status
	if !status.Valid {
		return errors.New("grype does not state a valid database")
	}
	if !declared.BuiltAt.IsZero() {
		built, err := time.Parse(time.RFC3339, status.Built)
		if err != nil || !built.Truncate(time.Second).Equal(declared.BuiltAt.Truncate(time.Second)) {
			return errors.New("grype used a database built at another time than the snapshot's")
		}
	}
	return nil
}

// grypeFixStates maps Grype's fix states to the result's.
//
// @spec RESULT-FIND-005, RESULT-FIND-007, RESULT-ADAPT-010, SCAN-XLAT-016
var grypeFixStates = map[string]string{
	"fixed": result.FixFixed, "not-fixed": result.FixNotFixed, "wont-fix": result.FixWontFix, "unknown": result.FixUnknown,
}

// fixState maps a tool's fix state, giving UNKNOWN for one the table lacks.
func fixState(states map[string]string, reported string) string {
	if state, ok := states[reported]; ok {
		return state
	}
	return result.FixUnknown
}

type grypeMatch struct {
	Vulnerability struct {
		ID         string `json:"id"`
		Namespace  string `json:"namespace"`
		Severity   string `json:"severity"`
		DataSource string `json:"dataSource"`
		CVSS       []struct {
			Source  string `json:"source"`
			Version string `json:"version"`
			Vector  string `json:"vector"`
			Metrics struct {
				BaseScore float64 `json:"baseScore"`
			} `json:"metrics"`
		} `json:"cvss"`
		Fix struct {
			State    string   `json:"state"`
			Versions []string `json:"versions"`
		} `json:"fix"`
		EPSS           []grypeEPSS `json:"epss"`
		KnownExploited []struct {
			CVE string `json:"cve"`
		} `json:"knownExploited"`
	} `json:"vulnerability"`
	Related []struct {
		ID string `json:"id"`
	} `json:"relatedVulnerabilities"`
	Artifact struct {
		ID string `json:"id"`
	} `json:"artifact"`
}

type grypeEPSS struct {
	CVE        string  `json:"cve"`
	EPSS       float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date"`
}

// readGrype reads Grype's JSON. Packages take the identity the catalog gives them.
//
// @spec SCAN-GRYPE-001, SCAN-GRYPE-002, SCAN-GRYPE-003, SCAN-FIELD-004
// @spec RESULT-ADAPT-003, RESULT-ADAPT-006, RESULT-ADAPT-007, RESULT-ADAPT-009
// @spec SCAN-JUDGE-005, SCAN-JUDGE-008
func readGrype(data []byte, cat catalog) ([]result.RawFinding, error) {
	var document grypeJSON
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if document.Matches == nil {
		return nil, errors.New("the document has no list of matches")
	}
	var findings []result.RawFinding
	for _, match := range *document.Matches {
		if strings.TrimSpace(match.Vulnerability.ID) == "" {
			return nil, errors.New("a match names no vulnerability")
		}
		p, listed := cat.byID[match.Artifact.ID]
		if !listed {
			return nil, fmt.Errorf("a match names a package the catalog does not hold")
		}
		findings = append(findings, match.findings(p)...)
	}
	return findings, nil
}

// findings gives one raw finding, or one per CVE for an advisory naming CVEs.
func (m grypeMatch) findings(p result.Package) []result.RawFinding {
	v := m.Vulnerability
	base := result.RawFinding{
		ReportedID:  v.ID,
		Package:     p,
		Severity:    v.Severity,
		FixState:    fixState(grypeFixStates, v.Fix.State),
		FixReported: v.Fix.State,
		FixVersions: v.Fix.Versions,
		URL:         v.DataSource,
	}
	namespace, _, _ := strings.Cut(v.Namespace, ":")
	for _, rating := range v.CVSS {
		provider := rating.Source
		if provider == "" {
			provider = namespace
		}
		base.CVSS = append(base.CVSS, result.CVSS{
			Version: rating.Version, Score: rating.Metrics.BaseScore, Vector: rating.Vector, Provider: provider,
		})
	}

	var cves []string
	for _, related := range m.Related {
		if strings.HasPrefix(related.ID, "CVE-") && !slices.Contains(cves, related.ID) {
			cves = append(cves, related.ID)
		}
	}
	slices.Sort(cves)

	switch {
	case strings.HasPrefix(v.ID, "CVE-"):
		return []result.RawFinding{m.withExploitData(base, []string{v.ID})}
	case strings.HasPrefix(v.ID, "GHSA-"):
		base.EquivalentIDs = cves
		return []result.RawFinding{m.withExploitData(base, cves)}
	case len(cves) == 0:
		return []result.RawFinding{m.withExploitData(base, nil)}
	}
	var out []result.RawFinding
	for _, cve := range cves {
		f := base
		f.AdvisoryIDs, f.CoveredCVEs = []string{v.ID}, []string{cve}
		f.KEV = result.KEVNotListed
		for _, entry := range v.KnownExploited {
			if entry.CVE == cve {
				f.KEV = result.KEVListed
			}
		}
		for _, score := range v.EPSS {
			if score.CVE == cve {
				f.EPSS = score.value()
			}
		}
		out = append(out, f)
	}
	return out
}

// withExploitData adds what the match carries, preferring the score for one of
// the finding's own CVEs.
func (m grypeMatch) withExploitData(f result.RawFinding, cves []string) result.RawFinding {
	f.KEV = result.KEVNotListed
	if len(m.Vulnerability.KnownExploited) > 0 {
		f.KEV = result.KEVListed
	}
	if scores := m.Vulnerability.EPSS; len(scores) > 0 {
		i := slices.IndexFunc(scores, func(s grypeEPSS) bool { return slices.Contains(cves, s.CVE) })
		f.EPSS = scores[max(i, 0)].value()
	}
	return f
}

func (s grypeEPSS) value() *result.EPSS {
	return &result.EPSS{Score: s.EPSS, Percentile: s.Percentile, Date: s.Date}
}
