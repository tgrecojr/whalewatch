package scanning

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// Request is one image to scan. The context given with it carries the scan
// deadline.
type Request struct {
	ScanID        string
	CorrelationID string
	Attempt       int
	Layout        string // the image as an OCI layout
	Snapshot      string // the pinned vulnerability data
	Scratch       string // an empty directory for this scan
	StartedAt     time.Time
	// OnStage, when set, is called before the catalog stage and each scanner stage
	// that runs. The calls come one at a time, and the stage waits for each.
	OnStage func(logging.Stage, logging.Scanner)
}

// Report is what scanning one image established. Merging it is the caller's.
type Report struct {
	Cataloger result.CatalogerReport
	Adapters  []result.AdapterReport // Grype, then Trivy
	Failures  []result.Failure
	SBOM      []byte // CycloneDX; nil unless cataloging succeeded
	// WorkerFault says that something failed for a reason on this worker, such as
	// a damaged database, that another worker may not have.
	WorkerFault bool

	CatalogDuration  time.Duration
	ScannerDurations map[logging.Scanner]time.Duration // of the adapters that ran
}

// Scan catalogs one image and runs both adapters on it. Every failure is stated
// in the report.
//
// @spec SCAN-ORDER-001, SCAN-ORDER-002, SCAN-ORDER-003, SCAN-ORDER-004
// @spec SCAN-CAT-006, SCAN-LOG-001
// @spec SCAN-ORDER-005, SCAN-ORDER-006
// @spec RESULT-INPUT-007
func (s *Scanner) Scan(ctx context.Context, r Request) Report {
	// Tools run from their own directories, so every path must be absolute.
	for _, p := range []*string{&r.Layout, &r.Snapshot, &r.Scratch} {
		if absolute, err := filepath.Abs(*p); err == nil {
			*p = absolute
		}
	}

	announce := func(stage logging.Stage, scanner logging.Scanner) {
		if r.OnStage != nil {
			r.OnStage(stage, scanner)
		}
	}

	announce(logging.StageCatalog, "")
	start := time.Now()
	cataloged := s.catalog(ctx, r)
	report := Report{
		Cataloger:        cataloged.report,
		SBOM:             cataloged.cycloneDX,
		CatalogDuration:  time.Since(start),
		ScannerDurations: map[logging.Scanner]time.Duration{},
		WorkerFault:      isWorkerCause(cataloged.cause),
	}
	s.logStage(r, logging.StageCatalog, "", cataloged.cause, report.CatalogDuration)
	if cataloged.cause == causeScanTimeout {
		report.Failures = []result.Failure{{Code: result.GapScanTimeout, Component: "syft", Detail: details[causeScanTimeout]}}
	}

	adapters := []struct {
		name logging.Scanner
		runs bool
		run  func(result.AdapterReport) (result.AdapterReport, cause, bool)
	}{
		{logging.ScannerGrype, cataloged.cause == causeNone, func(base result.AdapterReport) (result.AdapterReport, cause, bool) {
			return s.grype(ctx, r, cataloged, base)
		}},
		{logging.ScannerTrivy, true, func(base result.AdapterReport) (result.AdapterReport, cause, bool) {
			return s.trivy(ctx, r, cataloged.report, base)
		}},
	}
	report.Adapters = make([]result.AdapterReport, len(adapters))
	durations := make([]time.Duration, len(adapters))
	ran := make([]bool, len(adapters))
	causes := make([]cause, len(adapters))
	var wait sync.WaitGroup
	for i, adapter := range adapters {
		base := s.base(r, adapter.name)
		// What stands if the adapter panics.
		report.Adapters[i] = base
		report.Adapters[i].Status, report.Adapters[i].Detail = result.StatusFailed, "the adapter failed unexpectedly"
		if adapter.runs {
			announce(logging.StageScanner, adapter.name)
		}
		wait.Add(1)
		s.config.Log.Go(func() {
			defer wait.Done()
			began := time.Now()
			got, why, did := adapter.run(base)
			report.Adapters[i], ran[i], causes[i] = got, did, why
			if did {
				durations[i] = time.Since(began)
				s.logStage(r, logging.StageScanner, adapter.name, why, durations[i])
			}
		})
	}
	wait.Wait()
	for i, adapter := range adapters {
		if ran[i] {
			report.ScannerDurations[adapter.name] = durations[i]
		}
		// A scanner given a damaged database fails like any other tool, so a
		// failure is followed by a look at what the scanner was given.
		if isWorkerCause(causes[i]) ||
			report.Adapters[i].Status == result.StatusFailed && !databasesReadable(ctx, r.Snapshot, adapter.name) {
			report.WorkerFault = true
		}
	}
	return report
}

// isWorkerCause reports whether a step failed for a reason on this worker.
func isWorkerCause(why cause) bool {
	return why == causeUnavailable || why == causeInternal || why == causeDatabaseUnreadable
}

// databasesReadable reports whether a scanner's databases are still usable, as
// far as can be told without the scanner.
func databasesReadable(ctx context.Context, snapshot string, name logging.Scanner) bool {
	if name == logging.ScannerGrype {
		db, err := openGrypeDB(context.WithoutCancel(ctx), snapshot)
		if err != nil {
			return false
		}
		db.close()
		return true
	}
	for dir, file := range map[string]string{"db": "trivy.db", "java-db": "trivy-java.db"} {
		path := filepath.Join(snapshot, "trivy", dir)
		if info, err := os.Stat(filepath.Join(path, file)); err != nil || !info.Mode().IsRegular() {
			return false
		}
		if trivyDatabase(dir, path).BuiltAt.IsZero() {
			return false
		}
	}
	return true
}

var errorCodes = map[cause]logging.ErrorCode{
	causeUnavailable:        logging.ErrorToolUnavailable,
	causeExitNonZero:        logging.ErrorToolExitNonZero,
	causeKilled:             logging.ErrorToolKilled,
	causeStepTimeout:        logging.ErrorToolTimeout,
	causeScanTimeout:        logging.ErrorToolTimeout,
	causeOutputTooLarge:     logging.ErrorToolOutputTooLarge,
	causeOutputInvalid:      logging.ErrorToolOutputInvalid,
	causeDatabaseUnreadable: logging.ErrorDatabaseUnreadable,
	causeImageUnreadable:    logging.ErrorImageUnreadable,
}

// logStage records how a step ended.
//
// @spec SCAN-LOG-002, SCAN-LOG-003
func (s *Scanner) logStage(r Request, stage logging.Stage, scanner logging.Scanner, why cause, took time.Duration) {
	event := logging.StageCompletedEvent{
		CorrelationID: r.CorrelationID, ScanID: r.ScanID, Attempt: r.Attempt,
		Stage: stage, Scanner: scanner, Status: result.StatusSucceeded, Duration: took,
	}
	if why != causeNone {
		event.Status = result.StatusFailed
		if why == causeStepTimeout || why == causeScanTimeout {
			event.Status = result.StatusTimedOut
		}
		if event.ErrorCode = errorCodes[why]; event.ErrorCode == "" {
			event.ErrorCode = logging.ErrorUnknown
		}
	}
	s.config.Log.StageCompleted(event)
}

// cataloging is what the cataloger step produced.
type cataloging struct {
	report      result.CatalogerReport
	cause       cause
	cycloneDX   []byte
	syftJSON    string // path of the document Grype matches
	catalog     catalog
	unconfirmed []string
}

// catalog runs the cataloger step under its time limit. If any part fails, the
// step gives nothing but its failure.
//
// @spec SCAN-CAT-005, SCAN-CAT-009
func (s *Scanner) catalog(ctx context.Context, r Request) cataloging {
	step, cancel := context.WithTimeout(ctx, s.config.CatalogLimits.Time)
	defer cancel()
	out, why := s.assemble(step, r)
	if why != causeNone {
		// Whatever a part reported, running out of time is what stopped it.
		switch {
		case ctx.Err() != nil:
			why = causeScanTimeout
		case step.Err() != nil:
			why = causeStepTimeout
		}
		out = cataloging{report: result.CatalogerReport{Status: catalogerStatus(why)}}
	}
	out.cause, out.report.Version = why, s.versions.syft
	return out
}

// assemble catalogs the image and builds the cataloger report.
//
// @spec SCAN-CAT-001, SCAN-CAT-002, SCAN-CAT-004, SCAN-IDX-007, SCAN-JAVA-005
func (s *Scanner) assemble(ctx context.Context, r Request) (cataloging, cause) {
	var out cataloging
	if ctx.Err() != nil {
		return out, causeScanTimeout
	}
	imageOS, err := readImageOS(r.Layout)
	if err != nil {
		return out, causeImageUnreadable
	}
	layers, err := readLayers(r.Layout)
	if err != nil {
		return out, causeImageUnreadable
	}

	syft, why := s.runTool(ctx, r, formatSyft, s.config.CatalogLimits, func(ws workspace) (command, error) {
		return syftScan(s.config.Syft, ws, r.Layout)
	})
	if why != causeNone {
		return out, why
	}
	data, err := os.ReadFile(syft)
	if err != nil {
		return out, causeOutputInvalid
	}
	identified, err := identifyJava(ctx, data, r.Snapshot)
	if err != nil {
		return out, causeOutputInvalid
	}
	if identified.databaseError != nil {
		s.config.Log.InternalError(logging.InternalErrorEvent{
			ErrorCode: logging.ErrorDatabaseUnreadable, Err: identified.databaseError,
			CorrelationID: r.CorrelationID, ScanID: r.ScanID, Attempt: r.Attempt,
		})
	}
	index, err := buildIndex(ctx, r.Layout)
	if err != nil {
		return out, causeImageUnreadable
	}
	out.catalog, err = readSyft(identified.sbom, layers, emptyRPMDatabases(ctx, index, r.Scratch)...)
	if err != nil {
		return out, causeOutputInvalid
	}

	out.unconfirmed = identified.unconfirmed
	out.syftJSON = filepath.Join(r.Scratch, "syft.json")
	if err := os.WriteFile(out.syftJSON, identified.sbom, 0o600); err != nil {
		return out, causeInternal
	}
	converted, why := s.runTool(ctx, r, formatCycloneDX, s.config.CatalogLimits, func(ws workspace) (command, error) {
		return syftConvert(s.config.Syft, ws, out.syftJSON)
	})
	if why != causeNone {
		return out, why
	}
	cycloneDX, err := os.ReadFile(converted)
	if err != nil {
		return out, causeOutputInvalid
	}
	if out.cycloneDX, err = markIdentified(cycloneDX, identified.fromDatabase); err != nil {
		return out, causeOutputInvalid
	}

	out.report = result.CatalogerReport{
		Status:   result.StatusSucceeded,
		Packages: markExemptions(out.catalog, identified.unconfirmed, imageOS),
		OS:       operatingSystem(index, out.catalog),
		Unread:   append(slices.Clone(out.catalog.unread), skippedFiles(index, out.catalog)...),
	}
	return out, causeNone
}

// runTool runs one tool in a workspace of its own and returns its output file.
func (s *Scanner) runTool(ctx context.Context, r Request, f format, limits Limits, build func(workspace) (command, error)) (string, cause) {
	ws, err := newWorkspace(r.Scratch)
	if err != nil {
		return "", causeInternal
	}
	c, err := build(ws)
	if err != nil {
		return "", causeInternal
	}
	return c.output, execute(ctx, c, f, limits)
}

// base is what every report of an adapter states, however the adapter ends.
//
// @spec SCAN-FIELD-001, SCAN-FIELD-002
// @spec RESULT-INPUT-009, RESULT-SUPP-006
func (s *Scanner) base(r Request, name logging.Scanner) result.AdapterReport {
	if name == logging.ScannerGrype {
		return result.AdapterReport{
			Scanner: result.ScannerGrype, Version: s.versions.grype, ClaimsCoverage: true,
			Databases: []result.Database{databaseFromManifest(r.Snapshot, "grype")},
		}
	}
	return result.AdapterReport{
		Scanner: result.ScannerTrivy, Version: s.versions.trivy,
		Databases: []result.Database{
			databaseFromManifest(r.Snapshot, "trivy"),
			databaseFromManifest(r.Snapshot, "trivy-java"),
		},
	}
}

// trivyDatabase is one of Trivy's databases, with an unknown build time when its
// metadata cannot give one.
func trivyDatabase(name, dir string) result.Database {
	out := result.Database{Name: name}
	var metadata struct{ UpdatedAt time.Time }
	data, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err == nil && json.Unmarshal(data, &metadata) == nil {
		out.BuiltAt = metadata.UpdatedAt
	}
	return out
}

// ended states how an adapter's run went. Only a successful one keeps what it
// found.
//
// @spec SCAN-JUDGE-002, SCAN-JUDGE-003, SCAN-JUDGE-004, SCAN-FIELD-003
func ended(ctx context.Context, report result.AdapterReport, why cause) (result.AdapterReport, cause, bool) {
	if why != causeNone && ctx.Err() != nil {
		why = causeScanTimeout
	}
	report.Status, report.Timeout, report.Detail = adapterOutcome(why)
	if why != causeNone {
		report.OS, report.Packages, report.Findings = result.AdapterOS{}, nil, nil
	}
	return report, why, true
}

// grype matches the cataloger's document and judges support and coverage.
//
// @spec SCAN-GRYPE-004, SCAN-COV-006
func (s *Scanner) grype(ctx context.Context, r Request, cataloged cataloging, report result.AdapterReport) (result.AdapterReport, cause, bool) {
	if cataloged.cause != causeNone {
		report.Status, report.Detail = result.StatusNotRun, "cataloging did not succeed"
		return report, causeNone, false
	}
	output, why := s.runTool(ctx, r, formatGrype, s.config.GrypeLimits, func(ws workspace) (command, error) {
		return grypeScan(s.config.Grype, ws, cataloged.syftJSON, r.Snapshot)
	})
	if why == causeNone {
		why = judgeGrype(ctx, r, cataloged, output, &report)
	}
	return ended(ctx, report, why)
}

// judgeGrype fills the report from Grype's output and the database.
func judgeGrype(ctx context.Context, r Request, cataloged cataloging, output string, report *result.AdapterReport) cause {
	db, err := openGrypeDB(ctx, r.Snapshot)
	if err != nil {
		return causeDatabaseUnreadable
	}
	defer db.close()
	data, err := os.ReadFile(output)
	if err != nil {
		return causeOutputInvalid
	}
	if report.Findings, err = readGrype(data, cataloged.catalog); err != nil {
		return causeOutputInvalid
	}
	var supportErr, coverageErr error
	report.OS, supportErr = db.support(ctx, cataloged.report.OS, r.StartedAt)
	report.Packages, coverageErr = db.coverage(ctx, cataloged.catalog, cataloged.unconfirmed)
	if errors.Join(supportErr, coverageErr) != nil {
		return causeDatabaseUnreadable
	}
	return causeNone
}

// trivy scans the image itself, whether or not cataloging succeeded.
//
// @spec SCAN-FIELD-007
func (s *Scanner) trivy(ctx context.Context, r Request, cataloger result.CatalogerReport, report result.AdapterReport) (result.AdapterReport, cause, bool) {
	output, why := s.runTool(ctx, r, formatTrivy, s.config.TrivyLimits, func(ws workspace) (command, error) {
		return trivyScan(s.config.Trivy, ws, r.Layout, r.Snapshot)
	})
	if why == causeNone {
		// An image whose layers cannot be listed leaves findings without them.
		layers, _ := readLayers(r.Layout)
		data, err := os.ReadFile(output)
		var got trivyReport
		if err == nil {
			got, err = readTrivy(data, cataloger, layers)
		}
		if err != nil {
			why = causeOutputInvalid
		}
		report.OS, report.Packages, report.Findings = got.os, got.packages, got.findings
	}
	return ended(ctx, report, why)
}

// databaseFromManifest is a database as an adapter report declares it, with the
// build time the snapshot's manifest gives, or an unknown one when the manifest
// cannot give it.
//
// @spec SCAN-FIELD-002, DIST-SNAP-009
func databaseFromManifest(snapshot, name string) result.Database {
	out := result.Database{Name: name}
	data, err := os.ReadFile(filepath.Join(snapshot, "manifest.json"))
	if err != nil {
		return out
	}
	var manifest struct {
		Databases []struct {
			Name  string `json:"name"`
			Built string `json:"built"`
		} `json:"databases"`
	}
	if json.Unmarshal(data, &manifest) != nil {
		return out
	}
	for _, d := range manifest.Databases {
		if d.Name != name {
			continue
		}
		if built, err := time.Parse(time.RFC3339, d.Built); err == nil {
			out.BuiltAt = built.UTC()
		}
	}
	return out
}
