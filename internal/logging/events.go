package logging

import (
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/result"
)

// ErrorCode is a value from the fixed list of error codes.
type ErrorCode string

// Error codes. A component's design adds its codes here.
const (
	ErrorUnknown    ErrorCode = "UNKNOWN"
	ErrorLibraryLog ErrorCode = "LIBRARY_LOG"
	ErrorPanic      ErrorCode = "PANIC"

	ErrorToolUnavailable     ErrorCode = "TOOL_UNAVAILABLE"
	ErrorToolExitNonZero     ErrorCode = "TOOL_EXIT_NONZERO"
	ErrorToolKilled          ErrorCode = "TOOL_KILLED"
	ErrorToolTimeout         ErrorCode = "TOOL_TIMEOUT"
	ErrorToolOutputTooLarge  ErrorCode = "TOOL_OUTPUT_TOO_LARGE"
	ErrorToolOutputInvalid   ErrorCode = "TOOL_OUTPUT_INVALID"
	ErrorDatabaseUnreadable  ErrorCode = "DATABASE_UNREADABLE"
	ErrorImageUnreadable     ErrorCode = "IMAGE_UNREADABLE"
	ErrorStorageUnavailable  ErrorCode = "STORAGE_UNAVAILABLE"
	ErrorJobStoreUnavailable ErrorCode = "JOB_STORE_UNAVAILABLE"

	// Pull-stage codes, from registry access and the worker.
	ErrorImageNotFound          ErrorCode = "IMAGE_NOT_FOUND"
	ErrorRegistryRefused        ErrorCode = "REGISTRY_REFUSED"
	ErrorImageLimitExceeded     ErrorCode = "IMAGE_LIMIT_EXCEEDED"
	ErrorImageFormatUnsupported ErrorCode = "IMAGE_FORMAT_UNSUPPORTED"
	ErrorRegistryContentInvalid ErrorCode = "REGISTRY_CONTENT_INVALID"
	ErrorRegistryUnavailable    ErrorCode = "REGISTRY_UNAVAILABLE"
	ErrorInternal               ErrorCode = "INTERNAL_ERROR"

	// The service's own credentials for a registry, from registry access.
	ErrorRegistryCredentialsUnavailable ErrorCode = "REGISTRY_CREDENTIALS_UNAVAILABLE"
	ErrorRegistryCredentialsDenied      ErrorCode = "REGISTRY_CREDENTIALS_DENIED"
)

// errorCodes and reasonCodes are the fixed lists; any other value is written as
// UNKNOWN.
//
// @spec OBS-SAFE-003
var errorCodes = []ErrorCode{
	ErrorUnknown, ErrorLibraryLog, ErrorPanic, ErrorToolUnavailable, ErrorToolExitNonZero, ErrorToolKilled,
	ErrorToolTimeout, ErrorToolOutputTooLarge, ErrorToolOutputInvalid, ErrorDatabaseUnreadable, ErrorImageUnreadable,
	ErrorStorageUnavailable, ErrorJobStoreUnavailable,
	ErrorImageNotFound, ErrorRegistryRefused, ErrorImageLimitExceeded, ErrorImageFormatUnsupported,
	ErrorRegistryContentInvalid, ErrorRegistryUnavailable, ErrorInternal,
	ErrorRegistryCredentialsUnavailable, ErrorRegistryCredentialsDenied,
	ErrorUpstreamUnavailable, ErrorDiskFull, ErrorPublishConflict, ErrorSnapshotNotPublished,
	ErrorSchemaBehind, ErrorSchemaAhead, ErrorScratchNotRemoved,
}

var reasonCodes = []ReasonCode{
	ReasonUnknown, ReasonInvalidReference, ReasonShutdown, ReasonCompleted, ReasonFailed,
	ReasonLeaseExpired, ReasonPullFailed, ReasonWorkerNotReady, ReasonResultRefused,
	ReasonTokenMissing, ReasonTokenInvalid, ReasonTokenExpired, ReasonNotAuthorized,
	ReasonPlatformRequired, ReasonPlatformUnavailable, ReasonImageNotFound, ReasonRegistryUnavailable,
	ReasonImageUnsupported, ReasonImageLimitExceeded,
	ReasonChecksumMismatch, ReasonSignatureInvalid, ReasonSchemaUnsupported, ReasonDatabaseUnreadable,
	ReasonArchiveUnsafe, ReasonSnapshotNotNewer, ReasonDatabaseNotNewer, ReasonSnapshotFromFuture,
	ReasonKeyUnknown, ReasonDatabaseTooOld, ReasonNoSnapshot, ReasonUnsupportedSchema, ReasonContended,
	ReasonManifestInvalid,
	ReasonNoScratchSpace, ReasonScratchUnusable, ReasonScanFault, ReasonQueueFull, ReasonCallerLimitReached,
	ReasonConfinementUnavailable,
}

// ReasonCode is a value from the fixed list of reason codes.
type ReasonCode string

// Reason codes. A component's design adds its codes here.
const (
	ReasonUnknown          ReasonCode = "UNKNOWN"
	ReasonInvalidReference ReasonCode = "INVALID_REFERENCE"
	ReasonShutdown         ReasonCode = "SHUTDOWN"
	// ReasonCompleted and ReasonFailed are how a process that was not told to
	// stop ends: its one run is over, or it cannot go on.
	ReasonCompleted      ReasonCode = "COMPLETED"
	ReasonFailed         ReasonCode = "FAILED"
	ReasonLeaseExpired   ReasonCode = "LEASE_EXPIRED"
	ReasonPullFailed     ReasonCode = "PULL_FAILED"
	ReasonWorkerNotReady ReasonCode = "WORKER_NOT_READY"
	ReasonResultRefused  ReasonCode = "RESULT_REFUSED"

	ReasonTokenMissing        ReasonCode = "TOKEN_MISSING"
	ReasonTokenInvalid        ReasonCode = "TOKEN_INVALID"
	ReasonTokenExpired        ReasonCode = "TOKEN_EXPIRED"
	ReasonNotAuthorized       ReasonCode = "NOT_AUTHORIZED"
	ReasonPlatformRequired    ReasonCode = "PLATFORM_REQUIRED"
	ReasonPlatformUnavailable ReasonCode = "PLATFORM_UNAVAILABLE"
	ReasonImageNotFound       ReasonCode = "IMAGE_NOT_FOUND"
	ReasonRegistryUnavailable ReasonCode = "REGISTRY_UNAVAILABLE"
	ReasonImageUnsupported    ReasonCode = "IMAGE_UNSUPPORTED"
	ReasonImageLimitExceeded  ReasonCode = "IMAGE_LIMIT_EXCEEDED"
)

// Stage is one step of a scan.
type Stage string

// Stages.
const (
	StagePull        Stage = "pull"
	StageCatalog     Stage = "catalog"
	StageScanner     Stage = "scanner"
	StageMerge       Stage = "merge"
	StageSBOMStore   Stage = "sbom_store"
	StageResultStore Stage = "result_store"
)

// Scanner is a scanner's name, which its adapter gives. Any name of the shape
// the catalog defines is logged, so a new adapter needs no change here.
type Scanner string

// Site names where a panic was recovered. It is fixed in the code that recovers,
// and is never taken from the panic.
type Site string

// The scanners whalewatch ships adapters for.
const (
	ScannerGrype Scanner = "grype"
	ScannerTrivy Scanner = "trivy"
)

// Dependency is a service whalewatch relies on.
type Dependency string

// Dependencies.
const (
	DependencyPostgres    Dependency = "postgres"
	DependencyS3          Dependency = "s3"
	DependencyGatewayKeys Dependency = "gateway_keys"
	DependencyRegistry    Dependency = "registry"
)

// Request identifies one API request. Caller is the verified token's subject,
// and empty when no token was verified.
type Request struct {
	Correlation Correlation
	Caller      string
}

// Image identifies a resolved image.
type Image struct {
	Registry   string
	Repository string
	Digest     string
	Platform   string
}

// RequestCompletedEvent is request.completed.
type RequestCompletedEvent struct {
	Request  Request
	Method   string
	Route    string // route template, empty when no route matched
	Status   int
	Duration time.Duration
	ScanID   string // as named in the URL
}

// AuthRejectedEvent is auth.rejected.
type AuthRejectedEvent struct {
	Request   Request
	Reason    ReasonCode
	ScanID    string
	Reference string
}

// SubmissionEvent is scan.submitted or scan.attached.
type SubmissionEvent struct {
	Request   Request
	ScanID    string
	Image     Image
	Reference string
	Resolve   time.Duration
}

// ScanRejectedEvent is scan.rejected.
type ScanRejectedEvent struct {
	Request   Request
	Reference string
	Reason    ReasonCode
	Resolve   *time.Duration // nil when resolution was not attempted
}

// ResultReadEvent is result.read.
type ResultReadEvent struct {
	Request      Request
	ScanID       string
	Outcome      result.Outcome
	Completeness result.CompletenessStatus
}

// ScanStartedEvent is scan.started.
type ScanStartedEvent struct {
	CorrelationID string
	ScanID        string
	Image         Image
	Attempt       int
	Node          string
	SnapshotID    string
	QueueWait     time.Duration
}

// StageCompletedEvent is stage.completed.
type StageCompletedEvent struct {
	CorrelationID string
	ScanID        string
	Attempt       int
	Stage         Stage
	Scanner       Scanner // for the scanner stage
	Status        result.Status
	Duration      time.Duration
	ErrorCode     ErrorCode // for a stage that did not succeed
	Err           error
}

// ScanCompletedEvent is scan.completed for every request of one job.
type ScanCompletedEvent struct {
	ScanID    string
	Image     Image
	Started   Request
	Attached  []Request
	Attempt   int
	Result    result.Result
	Total     time.Duration
	QueueWait time.Duration
	Pull      *time.Duration // nil when the stage did not run
	Catalog   *time.Duration
	Merge     *time.Duration
	SBOMStore *time.Duration
	Scanners  map[Scanner]time.Duration
}

// ScanRequeuedEvent is scan.requeued.
type ScanRequeuedEvent struct {
	CorrelationID string
	ScanID        string
	Attempt       int
	Reason        ReasonCode
	Stage         Stage
}

// ScanFailedEvent is scan.failed for every request of one job.
type ScanFailedEvent struct {
	ScanID   string
	Image    Image
	Started  Request
	Attached []Request
	Attempt  int
	Reason   ReasonCode
	Stage    Stage
	Total    time.Duration
}

// DBFetchFailedEvent is db.fetch.failed.
type DBFetchFailedEvent struct {
	Database  string
	ErrorCode ErrorCode
	Err       error
}

// DBPublishFailedEvent is db.publish.failed.
type DBPublishFailedEvent struct {
	SnapshotID string
	ErrorCode  ErrorCode
	Err        error
}

// DBSnapshotPublishedEvent is db.snapshot.published.
type DBSnapshotPublishedEvent struct {
	SnapshotID string
	Duration   time.Duration
}

// DBSnapshotRejectedEvent is db.snapshot.rejected.
type DBSnapshotRejectedEvent struct {
	SnapshotID string
	Database   string
	Reason     ReasonCode
}

// DBSyncFailedEvent is db.sync.failed.
type DBSyncFailedEvent struct {
	Node       string
	SnapshotID string
	ErrorCode  ErrorCode
	Err        error
}

// DBSnapshotActivatedEvent is db.snapshot.activated.
type DBSnapshotActivatedEvent struct {
	SnapshotID         string
	PreviousSnapshotID string
	Node               string
	Duration           time.Duration
}

// DBSnapshotRemovedEvent is db.snapshot.removed.
type DBSnapshotRemovedEvent struct {
	SnapshotID string
	Node       string
}

// DBStaleEvent is db.stale.
type DBStaleEvent struct {
	Node       string
	Database   string
	SnapshotID string
	AgeHours   int
}

// DependencyFailedEvent is dependency.failed.
type DependencyFailedEvent struct {
	Dependency    Dependency
	Host          string // for a registry
	ErrorCode     ErrorCode
	Err           error
	CorrelationID string
	ScanID        string
}

// InternalErrorEvent is error.internal.
type InternalErrorEvent struct {
	ErrorCode     ErrorCode
	Err           error
	Site          Site // for a recovered panic
	CorrelationID string
	ScanID        string
	Attempt       int // zero when not part of a scan attempt
}

// The helpers below write the field groups several events share.

func (l *line) errorCode(code ErrorCode) {
	if !slices.Contains(errorCodes, code) {
		code = ErrorUnknown
	}
	l.required("error_code", string(code))
}

func (l *line) reasonCode(code ReasonCode) {
	if !slices.Contains(reasonCodes, code) {
		code = ReasonUnknown
	}
	l.required("reason_code", string(code))
}

func (l *line) errorDetail(err error) { l.optional("error_detail", errorDetail(err)) }

func (l *line) failure(code ErrorCode, err error) {
	l.errorCode(code)
	l.errorDetail(err)
}

func (l *line) correlation(c Correlation) {
	l.required("correlation_id", shaped(c.ID, correlationPattern))
	l.required("correlation_id_source", listed(c.Source, sources))
}

func (l *line) request(r Request) {
	l.correlation(r.Correlation)
	l.required("caller", redact(r.Caller))
}

// anonymousRequest is for events where no token may have been verified.
func (l *line) anonymousRequest(r Request) {
	l.correlation(r.Correlation)
	l.optional("caller", redact(r.Caller))
}

func (l *line) scan(correlationID, scanID string) {
	l.required("correlation_id", shaped(correlationID, correlationPattern))
	l.required("scan_id", loggableScanID(scanID))
}

func (l *line) optionalScan(correlationID, scanID string) {
	l.optional("correlation_id", shaped(correlationID, correlationPattern))
	l.optional("scan_id", loggableScanID(scanID))
}

func (l *line) image(i Image) {
	l.required("registry", shaped(i.Registry, hostShape))
	l.required("repository", shaped(i.Repository, repositoryShape))
	l.required("digest", shaped(i.Digest, digestShape))
	l.required("platform", shaped(i.Platform, platformShape))
}

func method(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return m
	}
	return "OTHER"
}

// RequestCompleted logs request.completed.
//
// @spec OBS-LINE-007, OBS-API-002, OBS-API-003
func (l *Logger) RequestCompleted(e RequestCompletedEvent) {
	l.emit(levelInfo, "request.completed", func(f *line) {
		f.anonymousRequest(e.Request)
		f.required("method", method(e.Method))
		route := e.Route
		if route == "" {
			f.required("route", "unmatched")
		} else {
			f.required("route", shaped(route, routeShape))
		}

		f.number("status_code", e.Status)
		f.duration("duration_ms", e.Duration)
		f.optional("scan_id", loggableScanID(e.ScanID))
	})
}

// AuthRejected logs auth.rejected. A reference is written only for a verified
// caller.
//
// @spec OBS-API-014, OBS-API-015
func (l *Logger) AuthRejected(e AuthRejectedEvent) {
	l.emit(levelWarn, "auth.rejected", func(f *line) {
		f.anonymousRequest(e.Request)
		f.reasonCode(e.Reason)
		f.optional("scan_id", loggableScanID(e.ScanID))
		if e.Request.Caller != "" && e.Reference != "" {
			f.required("requested_reference", loggableReference(e.Reference))
		}
	})
}

func (l *Logger) submission(event string, e SubmissionEvent) {
	l.emit(levelInfo, event, func(f *line) {
		f.request(e.Request)
		f.required("scan_id", loggableScanID(e.ScanID))
		f.image(e.Image)
		f.required("requested_reference", loggableReference(e.Reference))
		f.duration("duration_resolve_ms", e.Resolve)
	})
}

// ScanSubmitted logs scan.submitted.
func (l *Logger) ScanSubmitted(e SubmissionEvent) { l.submission("scan.submitted", e) }

// ScanAttached logs scan.attached.
func (l *Logger) ScanAttached(e SubmissionEvent) { l.submission("scan.attached", e) }

// ScanRejected logs scan.rejected.
func (l *Logger) ScanRejected(e ScanRejectedEvent) {
	l.emit(levelWarn, "scan.rejected", func(f *line) {
		f.request(e.Request)
		f.required("requested_reference", loggableReference(e.Reference))
		f.reasonCode(e.Reason)
		f.optionalDuration("duration_resolve_ms", e.Resolve)
	})
}

// ResultRead logs result.read.
func (l *Logger) ResultRead(e ResultReadEvent) {
	l.emit(levelInfo, "result.read", func(f *line) {
		f.request(e.Request)
		f.required("scan_id", loggableScanID(e.ScanID))
		f.required("outcome", listed(e.Outcome, outcomes))
		f.required("completeness", listed(e.Completeness, completeness))
	})
}

// ScanStarted logs scan.started.
func (l *Logger) ScanStarted(e ScanStartedEvent) {
	l.emit(levelInfo, "scan.started", func(f *line) {
		f.scan(e.CorrelationID, e.ScanID)
		f.image(e.Image)
		f.number("attempt", e.Attempt)
		f.required("node", shaped(e.Node, hostShape))
		f.optional("snapshot_id", shaped(e.SnapshotID, snapshotShape))
		f.duration("duration_queue_wait_ms", e.QueueWait)
	})
}

// StageCompleted logs stage.completed.
//
// @spec OBS-JOB-004, OBS-SAFE-005
func (l *Logger) StageCompleted(e StageCompletedEvent) {
	succeeded := e.Status == result.StatusSucceeded
	at := levelWarn
	if succeeded {
		at = levelInfo
	}
	l.emit(at, "stage.completed", func(f *line) {
		f.scan(e.CorrelationID, e.ScanID)
		f.number("attempt", e.Attempt)
		f.required("stage", listed(e.Stage, stages))
		if e.Stage == StageScanner {
			f.required("scanner", shaped(string(e.Scanner), scannerShape))
		}
		f.required("status", listed(e.Status, statuses))
		f.duration("duration_ms", e.Duration)
		if succeeded {
			return
		}
		f.errorCode(e.ErrorCode)
		// Only the storing stages: other stages' errors can quote image content,
		// tool output, or registry responses.
		if e.Stage == StageSBOMStore || e.Stage == StageResultStore {
			f.errorDetail(e.Err)
		}
	})
}

// severities in descending order; a finding counts at the first one any of its
// sources gave it.
var severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"}

type summary struct {
	counts    []int // parallel to severities
	endOfLife bool
	gapCodes  string
}

// summarize reduces a result to what may be logged about it.
//
// @spec OBS-SUM-002, OBS-SUM-003, OBS-SUM-004, OBS-SUM-005, OBS-SAFE-001
func summarize(r result.Result) summary {
	s := summary{counts: make([]int, len(severities))}
	for _, finding := range r.Findings {
		highest := len(severities) - 1
		for _, source := range finding.Sources {
			if i := slices.Index(severities, source.Severity); i >= 0 {
				highest = min(highest, i)
			}
		}
		s.counts[highest]++
		s.endOfLife = s.endOfLife || finding.Type == result.TypeOSEndOfLife
	}
	codes := make([]string, 0, len(r.Completeness.Gaps))
	for _, gap := range r.Completeness.Gaps {
		code := string(gap.Code)
		if !gapCodeShape.MatchString(code) {
			code = "UNKNOWN"
		}
		codes = append(codes, code)
	}
	slices.Sort(codes)
	s.gapCodes = strings.Join(slices.Compact(codes), ",")
	return s
}

// perRequest emits one line for the request that started a job and one for each
// request that attached to it.
//
// @spec OBS-JOB-009
func perRequest(started Request, attached []Request, emit func(r Request, primary bool)) {
	emit(started, true)
	for _, r := range attached {
		emit(r, false)
	}
}

// ScanCompleted logs one scan.completed line per request.
//
// @spec OBS-SUM-001, OBS-SUM-008, OBS-SUM-009
func (l *Logger) ScanCompleted(e ScanCompletedEvent) {
	s := summarize(e.Result)
	perRequest(e.Started, e.Attached, func(r Request, primary bool) {
		l.emit(levelInfo, "scan.completed", func(f *line) {
			f.request(r)
			f.required("scan_id", loggableScanID(e.ScanID))
			f.image(e.Image)
			f.number("attempt", e.Attempt)
			f.boolean("primary", primary)
			f.boolean("shared", len(e.Attached) > 0)
			f.required("outcome", listed(e.Result.Outcome, outcomes))
			f.required("completeness", listed(e.Result.Completeness.Status, completeness))
			// Empty means no gaps, so it is written as it is.
			f.add("gap_codes", s.gapCodes)
			f.boolean("os_end_of_life", s.endOfLife)
			f.number("findings_total", len(e.Result.Findings))
			for i, severity := range severities {
				f.number("findings_"+strings.ToLower(severity), s.counts[i])
			}
			f.optional("snapshot_id", shaped(e.Result.Snapshot.ID, snapshotShape))
			f.duration("duration_total_ms", e.Total)
			f.duration("duration_queue_wait_ms", e.QueueWait)
			f.optionalDuration("duration_pull_ms", e.Pull)
			f.optionalDuration("duration_catalog_ms", e.Catalog)
			f.optionalDuration("duration_merge_ms", e.Merge)
			f.optionalDuration("duration_sbom_store_ms", e.SBOMStore)
			for _, scanner := range slices.Sorted(maps.Keys(e.Scanners)) {
				// A name that is not of the shape would make a field of its own choosing.
				if scannerShape.MatchString(string(scanner)) {
					f.duration("duration_scanner_"+string(scanner)+"_ms", e.Scanners[scanner])
				}
			}
		})
	})
}

// ScanRequeued logs scan.requeued.
func (l *Logger) ScanRequeued(e ScanRequeuedEvent) {
	l.emit(levelWarn, "scan.requeued", func(f *line) {
		f.scan(e.CorrelationID, e.ScanID)
		f.number("attempt", e.Attempt)
		f.reasonCode(e.Reason)
		f.optional("stage", listed(e.Stage, stages))
	})
}

// ScanFailed logs one scan.failed line per request.
func (l *Logger) ScanFailed(e ScanFailedEvent) {
	perRequest(e.Started, e.Attached, func(r Request, primary bool) {
		l.emit(levelError, "scan.failed", func(f *line) {
			f.request(r)
			f.required("scan_id", loggableScanID(e.ScanID))
			f.image(e.Image)
			f.number("attempt", e.Attempt)
			f.reasonCode(e.Reason)
			f.optional("stage", listed(e.Stage, stages))
			f.boolean("primary", primary)
			f.duration("duration_total_ms", e.Total)
		})
	})
}

// DBFetchFailed logs db.fetch.failed.
func (l *Logger) DBFetchFailed(e DBFetchFailedEvent) {
	l.emit(levelWarn, "db.fetch.failed", func(f *line) {
		f.required("database", listed(e.Database, databases))
		f.failure(e.ErrorCode, e.Err)
	})
}

// DBPublishFailed logs db.publish.failed.
func (l *Logger) DBPublishFailed(e DBPublishFailedEvent) {
	l.emit(levelError, "db.publish.failed", func(f *line) {
		f.required("snapshot_id", shaped(e.SnapshotID, snapshotShape))
		f.failure(e.ErrorCode, e.Err)
	})
}

// DBSnapshotPublished logs db.snapshot.published.
func (l *Logger) DBSnapshotPublished(e DBSnapshotPublishedEvent) {
	l.emit(levelInfo, "db.snapshot.published", func(f *line) {
		f.required("snapshot_id", shaped(e.SnapshotID, snapshotShape))
		f.duration("duration_ms", e.Duration)
	})
}

// DBSnapshotRejected logs db.snapshot.rejected.
func (l *Logger) DBSnapshotRejected(e DBSnapshotRejectedEvent) {
	l.emit(levelError, "db.snapshot.rejected", func(f *line) {
		f.required("snapshot_id", shaped(e.SnapshotID, snapshotShape))
		f.optional("database", listed(e.Database, databases))
		f.reasonCode(e.Reason)
	})
}

// DBSyncFailed logs db.sync.failed.
func (l *Logger) DBSyncFailed(e DBSyncFailedEvent) {
	l.emit(levelError, "db.sync.failed", func(f *line) {
		f.required("node", shaped(e.Node, hostShape))
		f.optional("snapshot_id", shaped(e.SnapshotID, snapshotShape))
		f.failure(e.ErrorCode, e.Err)
	})
}

// DBSnapshotActivated logs db.snapshot.activated.
func (l *Logger) DBSnapshotActivated(e DBSnapshotActivatedEvent) {
	l.emit(levelInfo, "db.snapshot.activated", func(f *line) {
		f.required("snapshot_id", shaped(e.SnapshotID, snapshotShape))
		f.optional("previous_snapshot_id", shaped(e.PreviousSnapshotID, snapshotShape))
		f.required("node", shaped(e.Node, hostShape))
		f.duration("duration_ms", e.Duration)
	})
}

// DBSnapshotRemoved logs db.snapshot.removed.
func (l *Logger) DBSnapshotRemoved(e DBSnapshotRemovedEvent) {
	l.emit(levelInfo, "db.snapshot.removed", func(f *line) {
		f.required("snapshot_id", shaped(e.SnapshotID, snapshotShape))
		f.required("node", shaped(e.Node, hostShape))
	})
}

// DBStale logs db.stale.
func (l *Logger) DBStale(e DBStaleEvent) {
	l.emit(levelError, "db.stale", func(f *line) {
		f.required("node", shaped(e.Node, hostShape))
		f.required("database", listed(e.Database, databases))
		f.required("snapshot_id", shaped(e.SnapshotID, snapshotShape))
		f.number("age_hours", e.AgeHours)
	})
}

// DependencyFailed logs dependency.failed.
func (l *Logger) DependencyFailed(e DependencyFailedEvent) {
	l.emit(levelError, "dependency.failed", func(f *line) {
		f.required("dependency", listed(e.Dependency, dependencies))
		f.optional("host", shaped(e.Host, hostShape))
		f.failure(e.ErrorCode, e.Err)
		f.optionalScan(e.CorrelationID, e.ScanID)
	})
}

// ServiceStarted logs service.started.
//
// @spec OBS-DATA-008
func (l *Logger) ServiceStarted() { l.emit(levelInfo, "service.started", nil) }

// ServiceStopping logs service.stopping.
//
// @spec OBS-DATA-008
func (l *Logger) ServiceStopping(reason ReasonCode) {
	l.emit(levelInfo, "service.stopping", func(f *line) { f.reasonCode(reason) })
}

var settingName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// ServiceRefused logs service.refused. Only names of the form of a setting's
// name are written, so that no value can be.
//
// @spec OBS-DATA-010
func (l *Logger) ServiceRefused(settings []string) {
	var names []string
	for _, name := range settings {
		if settingName.MatchString(name) {
			names = append(names, name)
		}
	}
	l.emit(levelError, "service.refused", func(f *line) { f.required("settings", strings.Join(names, ",")) })
}

// InternalError logs error.internal.
func (l *Logger) InternalError(e InternalErrorEvent) {
	l.emit(levelError, "error.internal", func(f *line) {
		f.failure(e.ErrorCode, e.Err)
		f.optional("site", site(e.Site))
		f.optionalScan(e.CorrelationID, e.ScanID)
		if e.Attempt > 0 {
			f.number("attempt", e.Attempt)
		}
	})
}

// RegistryRejectedEvent is registry.rejected.
type RegistryRejectedEvent struct {
	Host          string
	Status        int
	CorrelationID string
	ScanID        string
}

// RegistryRejected logs registry.rejected: a registry said an image does not
// exist or refused the service's credentials. A registry may answer 404 for an
// image the credentials may not read, so the operator needs the host and status.
//
// @spec REG-OBS-003, OBS-DATA-016, OBS-LINE-009
func (l *Logger) RegistryRejected(e RegistryRejectedEvent) {
	l.emit(levelWarn, "registry.rejected", func(f *line) {
		f.required("host", shaped(e.Host, hostShape))
		f.number("status_code", e.Status)
		f.optionalScan(e.CorrelationID, e.ScanID)
	})
}

// Codes added by database distribution.
const (
	ErrorUpstreamUnavailable ErrorCode = "UPSTREAM_UNAVAILABLE"
	ErrorDiskFull            ErrorCode = "DISK_FULL"
	ErrorPublishConflict     ErrorCode = "PUBLISH_CONFLICT"
	// ErrorSnapshotNotPublished is a store that holds no pointer yet.
	ErrorSnapshotNotPublished ErrorCode = "SNAPSHOT_NOT_PUBLISHED"

	ReasonChecksumMismatch   ReasonCode = "CHECKSUM_MISMATCH"
	ReasonSignatureInvalid   ReasonCode = "SIGNATURE_INVALID"
	ReasonSchemaUnsupported  ReasonCode = "SCHEMA_UNSUPPORTED"
	ReasonDatabaseUnreadable ReasonCode = "DATABASE_UNREADABLE"
	ReasonArchiveUnsafe      ReasonCode = "ARCHIVE_UNSAFE"
	ReasonSnapshotNotNewer   ReasonCode = "SNAPSHOT_NOT_NEWER"
	ReasonDatabaseNotNewer   ReasonCode = "DATABASE_NOT_NEWER"
	ReasonSnapshotFromFuture ReasonCode = "SNAPSHOT_FROM_FUTURE"
	ReasonKeyUnknown         ReasonCode = "KEY_UNKNOWN"
	ReasonDatabaseTooOld     ReasonCode = "DATABASE_TOO_OLD"
	ReasonNoSnapshot         ReasonCode = "NO_SNAPSHOT"
	ReasonUnsupportedSchema  ReasonCode = "UNSUPPORTED_SCHEMA"
	ReasonContended          ReasonCode = "CONTENDED"
	// ReasonManifestInvalid is a manifest that is signed but not well formed.
	ReasonManifestInvalid ReasonCode = "MANIFEST_INVALID"

	// ReasonConfinementUnavailable is a worker that cannot confine its tools.
	ReasonConfinementUnavailable ReasonCode = "CONFINEMENT_UNAVAILABLE"
)

// DBSnapshotHeldEvent is db.snapshot.held.
type DBSnapshotHeldEvent struct {
	SnapshotID  string
	Node        string
	HeldMinutes int
}

// WorkerNotReadyEvent is worker.not_ready.
type WorkerNotReadyEvent struct {
	Node   string
	Reason ReasonCode
}

// DBSnapshotHeld logs db.snapshot.held.
func (l *Logger) DBSnapshotHeld(e DBSnapshotHeldEvent) {
	l.emit(levelWarn, "db.snapshot.held", func(f *line) {
		f.required("snapshot_id", shaped(e.SnapshotID, snapshotShape))
		f.required("node", shaped(e.Node, hostShape))
		f.number("held_minutes", e.HeldMinutes)
	})
}

// WorkerNotReady logs worker.not_ready.
func (l *Logger) WorkerNotReady(e WorkerNotReadyEvent) {
	l.emit(levelWarn, "worker.not_ready", func(f *line) {
		f.required("node", shaped(e.Node, hostShape))
		f.reasonCode(e.Reason)
	})
}

// Codes added by the job lifecycle and the scan API for the queue's limits, the
// schema check, and a worker's scratch space.
const (
	ErrorSchemaBehind      ErrorCode = "SCHEMA_BEHIND"
	ErrorSchemaAhead       ErrorCode = "SCHEMA_AHEAD"
	ErrorScratchNotRemoved ErrorCode = "SCRATCH_NOT_REMOVED"

	ReasonNoScratchSpace     ReasonCode = "NO_SCRATCH_SPACE"
	ReasonScratchUnusable    ReasonCode = "SCRATCH_UNUSABLE"
	ReasonScanFault          ReasonCode = "SCAN_FAULT"
	ReasonQueueFull          ReasonCode = "QUEUE_FULL"
	ReasonCallerLimitReached ReasonCode = "CALLER_LIMIT_REACHED"
)

// QueueDepthEvent is queue.depth.
type QueueDepthEvent struct {
	Queued       int
	Running      int
	OldestQueued time.Duration // zero when nothing is queued
}

// QueueDepth logs queue.depth.
//
// @spec OBS-DATA-014
func (l *Logger) QueueDepth(e QueueDepthEvent) {
	l.emit(levelInfo, "queue.depth", func(f *line) {
		f.number("queued", e.Queued)
		f.number("running", e.Running)
		f.duration("duration_oldest_queued_ms", e.OldestQueued)
	})
}

// SchemaMigrated logs schema.migrated, with how many changes were applied.
//
// @spec OBS-DATA-015
func (l *Logger) SchemaMigrated(changes int) {
	l.emit(levelInfo, "schema.migrated", func(f *line) { f.number("changes", changes) })
}
