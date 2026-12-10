// Package result turns cataloger and scanner reports into a scan result.
package result

import "time"

// Status is the state of a scan step.
type Status string

// Step statuses.
const (
	StatusSucceeded Status = "SUCCEEDED"
	StatusFailed    Status = "FAILED"
	StatusTimedOut  Status = "TIMED_OUT"
	StatusNotRun    Status = "NOT_RUN"
)

// TimeoutScope says which time limit ran out for a step that timed out.
type TimeoutScope string

// Timeout scopes.
const (
	TimeoutAdapter TimeoutScope = "ADAPTER"
	TimeoutScan    TimeoutScope = "SCAN"
)

// Support is an operating system's support state.
type Support string

// Support values. Adapters report SupportUnknown; results report SupportUnconfirmed.
const (
	SupportSupported     Support = "SUPPORTED"
	SupportEndOfLife     Support = "END_OF_LIFE"
	SupportUnsupported   Support = "UNSUPPORTED"
	SupportUnknown       Support = "UNKNOWN"
	SupportUnconfirmed   Support = "UNCONFIRMED"
	SupportNotApplicable Support = "NOT_APPLICABLE"
	SupportNotDetermined Support = "NOT_DETERMINED"
)

// KEV is what one source knows about a vulnerability being known-exploited.
type KEV string

// Known-exploited values reported by a source.
const (
	KEVListed       KEV = "LISTED"
	KEVNotListed    KEV = "NOT_LISTED"
	KEVNotConsulted KEV = "NOT_CONSULTED"
)

// Fix states of the result's vocabulary, which each adapter maps its tool's to.
const (
	FixFixed    = "FIXED"
	FixNotFixed = "NOT_FIXED"
	FixWontFix  = "WONT_FIX"
	FixUnknown  = "UNKNOWN"
)

// Input is everything the merger works from.
type Input struct {
	ScanID         string
	Image          Image
	StartedAt      time.Time
	CompletedAt    time.Time
	SnapshotID     string // empty when no snapshot was pinned
	MaxDatabaseAge time.Duration
	Failures       []Failure
	Cataloger      CatalogerReport
	// Configured names every configured adapter, so that a missing report shows.
	Configured []string
	Adapters   []AdapterReport
	SBOM       SBOMInput
}

// Failure is a failure outside the cataloger and adapters, such as image retrieval.
type Failure struct {
	Code      GapCode
	Component string
	Detail    string
}

// Package is a software package as a tool reported it.
type Package struct {
	Type         string // purl type
	Name         string
	Version      string
	Arch         string
	PURL         string
	Locations    []Location
	GoMainModule bool
	// Mark says why the package may be exempt from coverage; empty for most.
	Mark ExemptionReason
	// AccountedBy is the package whose coverage a Java mark depends on.
	AccountedBy *Package
}

// ExemptionReason says why a package need not be covered.
type ExemptionReason string

// Exemption reasons other than the Go main module's, which GoMainModule marks.
const (
	ExemptionOSPackageFile   ExemptionReason = "OS_PACKAGE_FILE"
	ExemptionJavaRuntimeFile ExemptionReason = "JAVA_RUNTIME_FILE"
	ExemptionWindowsBinary   ExemptionReason = "WINDOWS_BINARY"
)

// Location is a file that declares a package.
type Location struct {
	Path        string
	LayerDigest string // empty when unknown
}

// CatalogerReport is what Syft found.
//
// @spec RESULT-INPUT-002
type CatalogerReport struct {
	Status   Status
	Version  string
	Packages []Package
	OS       CatalogerOS
	Unread   []UnreadItem
}

// CatalogerOS is the operating system as the cataloger saw it.
type CatalogerOS struct {
	Family            string
	Release           string
	HasReleaseFile    bool
	HasPackageDB      bool
	PackageDBReadable bool
}

// UnreadItem is content that could not be read.
type UnreadItem struct {
	Path   string
	Reason string
}

// AdapterReport is one scanner adapter's report.
type AdapterReport struct {
	Scanner        string
	Version        string
	Status         Status
	Detail         string
	Timeout        TimeoutScope
	ClaimsCoverage bool
	Databases      []Database
	OS             AdapterOS
	Packages       []ExaminedPackage
	Findings       []RawFinding
}

// Database is a vulnerability database a scanner depends on.
type Database struct {
	Name    string
	BuiltAt time.Time // zero when unknown
}

// AdapterOS is the operating system as an adapter saw it.
type AdapterOS struct {
	Family  string
	Release string
	Support Support
	EOLDate string // YYYY-MM-DD, empty when unknown
}

// ExaminedPackage is a package an adapter looked at.
type ExaminedPackage struct {
	Package Package
	Covered bool
}

// RawFinding is one match as a scanner reported it.
type RawFinding struct {
	ReportedID    string
	EquivalentIDs []string
	AdvisoryIDs   []string
	CoveredCVEs   []string
	Package       Package
	Severity      string
	CVSS          []CVSS
	FixState      string // one of the Fix values
	FixReported   string // the state as the tool gave it
	FixVersions   []string
	Title         string
	URL           string
	EPSS          *EPSS
	KEV           KEV
}

// CVSS is one CVSS rating.
type CVSS struct {
	Version  string  `json:"version"`
	Score    float64 `json:"score"`
	Vector   string  `json:"vector"`
	Provider string  `json:"provider"`
}

// EPSS is an exploit prediction score.
type EPSS struct {
	Score      float64
	Percentile float64
	Date       string // YYYY-MM-DD
}

// SBOMInput describes what happened to the SBOM document.
type SBOMInput struct {
	Produced     bool
	Stored       bool
	Format       string
	SpecVersion  string
	SHA256       string
	URL          string
	URLExpiresAt time.Time
}
