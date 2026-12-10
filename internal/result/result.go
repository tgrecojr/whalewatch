package result

import "time"

// SchemaVersion is the version of the result document.
const SchemaVersion = "2.0"

// Outcome is the headline answer of a scan.
type Outcome string

// Outcomes.
const (
	OutcomeVulnerable             Outcome = "VULNERABLE"
	OutcomeNoKnownVulnerabilities Outcome = "NO_KNOWN_VULNERABILITIES"
	OutcomeIndeterminate          Outcome = "INDETERMINATE"
)

// CompletenessStatus says whether everything was checked.
type CompletenessStatus string

// Completeness values.
const (
	Complete   CompletenessStatus = "COMPLETE"
	Incomplete CompletenessStatus = "INCOMPLETE"
)

// GapCode names why a scan is incomplete.
type GapCode string

// Gap codes.
const (
	GapImagePullFailed        GapCode = "IMAGE_PULL_FAILED"
	GapImageLimitExceeded     GapCode = "IMAGE_LIMIT_EXCEEDED"
	GapImageFormatUnsupported GapCode = "IMAGE_FORMAT_UNSUPPORTED"
	GapCatalogFailed          GapCode = "CATALOG_FAILED"
	GapCatalogIncomplete      GapCode = "CATALOG_INCOMPLETE"
	GapNoPackagesCataloged    GapCode = "NO_PACKAGES_CATALOGED"
	GapNoPackagesChecked      GapCode = "NO_PACKAGES_CHECKED"
	GapOSUnidentified         GapCode = "OS_UNIDENTIFIED"
	GapOSPackagesUnreadable   GapCode = "OS_PACKAGES_UNREADABLE"
	GapOSMismatch             GapCode = "OS_MISMATCH"
	GapOSEndOfLife            GapCode = "OS_END_OF_LIFE"
	GapOSUnsupported          GapCode = "OS_UNSUPPORTED"
	GapOSSupportUnconfirmed   GapCode = "OS_SUPPORT_UNCONFIRMED"
	GapPackageVersionUnknown  GapCode = "PACKAGE_VERSION_UNKNOWN"
	GapPackagesUnmatched      GapCode = "PACKAGES_UNMATCHED"
	GapScannerFailed          GapCode = "SCANNER_FAILED"
	GapScannerTimeout         GapCode = "SCANNER_TIMEOUT"
	GapDatabaseStale          GapCode = "DATABASE_STALE"
	GapDatabaseUnverified     GapCode = "DATABASE_UNVERIFIED"
	GapScanTimeout            GapCode = "SCAN_TIMEOUT"
	GapInternalError          GapCode = "INTERNAL_ERROR"
	// GapResultTooLarge is raised where a result is stored, not by the merger.
	GapResultTooLarge GapCode = "RESULT_TOO_LARGE"
)

// Retry says whether sending the same request again can close a gap.
type Retry string

// Retry values.
const (
	RetryMaySucceed          Retry = "MAY_SUCCEED"
	RetryAfterPlatformUpdate Retry = "AFTER_PLATFORM_UPDATE"
	RetryWillNotHelp         Retry = "WILL_NOT_HELP"
)

// Finding types.
const (
	TypeVulnerability = "VULNERABILITY"
	TypeOSEndOfLife   = "OS_END_OF_LIFE"
)

// Result is the scan result document.
type Result struct {
	SchemaVersion   string           `json:"schema_version"`
	ScanID          string           `json:"scan_id"`
	Outcome         Outcome          `json:"outcome"`
	Completeness    Completeness     `json:"completeness"`
	Image           Image            `json:"image"`
	OperatingSystem OperatingSystem  `json:"operating_system"`
	StartedAt       time.Time        `json:"started_at"`
	CompletedAt     time.Time        `json:"completed_at"`
	Snapshot        Snapshot         `json:"snapshot"`
	Cataloger       CatalogerSummary `json:"cataloger"`
	Scanners        []ScannerSummary `json:"scanners"`
	SBOM            SBOM             `json:"sbom"`
	FindingCount    int              `json:"finding_count"`
	FindingCounts   map[string]int   `json:"finding_counts"`
	Findings        []Finding        `json:"findings"`
}

// Image identifies what was scanned.
type Image struct {
	RequestedReference string `json:"requested_reference"`
	Registry           string `json:"registry"`
	Repository         string `json:"repository"`
	Digest             string `json:"digest"`
	Platform           string `json:"platform"`
}

// Completeness says what was and was not checked.
type Completeness struct {
	Status         CompletenessStatus `json:"status"`
	Gaps           []Gap              `json:"gaps"`
	ExemptionCount int                `json:"exemption_count"`
	Exemptions     []Exemption        `json:"exemptions"`
}

// Gap is one reason a scan is incomplete.
type Gap struct {
	Code       GapCode `json:"code"`
	Component  string  `json:"component"`
	Detail     string  `json:"detail"`
	Retry      Retry   `json:"retry"`
	Suggestion string  `json:"suggestion"`
	// Set for the package gaps: the count is of every affected package, and
	// the list holds the first of them.
	PackageType  string       `json:"package_type,omitempty"`
	PackageCount int          `json:"package_count,omitempty"`
	Packages     []PackageRef `json:"packages,omitempty"`
	// Set for CATALOG_INCOMPLETE in the same way.
	ItemCount int          `json:"item_count,omitempty"`
	Items     []UnreadPath `json:"items,omitempty"`
}

// UnreadPath is one item the cataloger could not read.
type UnreadPath struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// PackageRef names a package in a gap, an exemption, or a scanner's summary.
//
// @spec RESULT-DOC-018
type PackageRef struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Location string `json:"location"`
	// Architecture is set for the OS package types.
	Architecture string `json:"architecture,omitempty"`
	PURLStatus   string `json:"purl_status"`
	PURL         string `json:"purl,omitempty"`
}

// Exemption is a package excluded from the completeness conditions.
type Exemption struct {
	Reason string `json:"reason"`
	PackageRef
}

// OperatingSystem describes the image's operating system.
type OperatingSystem struct {
	Status  string  `json:"status"`
	Family  string  `json:"family,omitempty"`
	Version string  `json:"version,omitempty"`
	Support Support `json:"support"`
}

// Snapshot describes the vulnerability data used.
type Snapshot struct {
	Status string `json:"status"`
	ID     string `json:"id,omitempty"`
	// Databases is set, though it may be empty, when the snapshot is pinned.
	Databases *[]SnapshotDatabase `json:"databases,omitempty"`
}

// SnapshotDatabase is one database in a snapshot.
type SnapshotDatabase struct {
	Name          string     `json:"name"`
	BuiltAtStatus string     `json:"built_at_status"`
	BuiltAt       *time.Time `json:"built_at,omitempty"`
	Stale         bool       `json:"stale"`
}

// CatalogerSummary says what the cataloger did.
type CatalogerSummary struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Status       Status `json:"status"`
	PackageCount *int   `json:"package_count,omitempty"`
}

// ScannerSummary says what one adapter did.
type ScannerSummary struct {
	Name     string      `json:"name"`
	Version  string      `json:"version"`
	Status   Status      `json:"status"`
	Coverage *[]Coverage `json:"coverage,omitempty"`
	// NotInSBOM is set when both this adapter and the cataloger succeeded.
	NotInSBOM *PackageList `json:"packages_not_in_sbom,omitempty"`
}

// PackageList counts packages and names the first of them.
type PackageList struct {
	PackageCount int          `json:"package_count"`
	Packages     []PackageRef `json:"packages"`
}

// Coverage counts what an adapter covered for one package type.
type Coverage struct {
	PackageType  string `json:"package_type"`
	PackageCount int    `json:"package_count"`
	CoveredCount int    `json:"covered_count"`
}

// SBOM links to the SBOM document or says why there is none.
type SBOM struct {
	Status       string     `json:"status"`
	Format       string     `json:"format,omitempty"`
	SpecVersion  string     `json:"spec_version,omitempty"`
	SHA256       string     `json:"sha256,omitempty"`
	URL          string     `json:"url,omitempty"`
	URLExpiresAt *time.Time `json:"url_expires_at,omitempty"`
	Reason       string     `json:"reason,omitempty"`
}

// Finding is a vulnerability or an end-of-life operating system.
type Finding struct {
	ID   string `json:"id"`
	Type string `json:"type"`

	// Set for VULNERABILITY findings.
	Vulnerability  *Vulnerability  `json:"vulnerability,omitempty"`
	Package        *FindingPackage `json:"package,omitempty"`
	LocationStatus string          `json:"location_status,omitempty"`
	Locations      *[]FindingPath  `json:"locations,omitempty"`
	EPSS           *EPSSResult     `json:"epss,omitempty"`
	KnownExploited *KEVResult      `json:"known_exploited,omitempty"`

	// Set for OS_END_OF_LIFE findings.
	OperatingSystem *OSRelease `json:"operating_system,omitempty"`
	EndOfLife       *EndOfLife `json:"end_of_life,omitempty"`

	Sources []Source `json:"sources"`
}

// Vulnerability identifies a vulnerability.
type Vulnerability struct {
	ID      string   `json:"id"`
	Aliases []string `json:"aliases"`
}

// FindingPackage is the affected package.
type FindingPackage struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	// Architecture is set for the OS package types.
	Architecture string `json:"architecture,omitempty"`
	PURLStatus   string `json:"purl_status"`
	PURL         string `json:"purl,omitempty"`
	SBOM         string `json:"sbom"`
}

// FindingPath is where the affected package is declared.
type FindingPath struct {
	Path  string `json:"path"`
	Layer Layer  `json:"layer"`
}

// Layer is the image layer holding a path.
type Layer struct {
	Status string `json:"status"`
	Digest string `json:"digest,omitempty"`
}

// Source is what one scanner said about a finding.
type Source struct {
	Scanner            string  `json:"scanner"`
	ReportedID         string  `json:"reported_id,omitempty"`
	Severity           string  `json:"severity"`
	SeverityAsReported *string `json:"severity_as_reported,omitempty"`
	SeverityAssignedBy string  `json:"severity_assigned_by,omitempty"`
	CVSS               *[]CVSS `json:"cvss,omitempty"`
	Fix                *Fix    `json:"fix,omitempty"`
	Title              *string `json:"title,omitempty"`
	URL                *string `json:"url,omitempty"`
}

// Fix is a source's fix information.
type Fix struct {
	State           string   `json:"state"`
	StateAsReported string   `json:"state_as_reported"`
	Versions        []string `json:"versions"`
}

// EPSSResult is the finding's EPSS value, if any.
type EPSSResult struct {
	Status     string   `json:"status"`
	Score      *float64 `json:"score,omitempty"`
	Percentile *float64 `json:"percentile,omitempty"`
	Date       string   `json:"date,omitempty"`
	Scanner    string   `json:"scanner,omitempty"`
}

// KEVResult is the finding's known-exploited status.
type KEVResult struct {
	Status string `json:"status"`
}

// OSRelease names an operating system release.
type OSRelease struct {
	Family  string `json:"family"`
	Version string `json:"version"`
}

// EndOfLife says when a release reached end of life.
type EndOfLife struct {
	Status string `json:"status"`
	Date   string `json:"date,omitempty"`
}
