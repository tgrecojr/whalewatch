package scanning

import (
	"context"
	"encoding/json"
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
	Adapters  []result.AdapterReport // one from each configured adapter, in order
	// Configured names the configured adapters, for the merger to check the
	// reports against.
	Configured []string
	Failures   []result.Failure
	SBOM       []byte // CycloneDX; nil unless cataloging succeeded
	// WorkerFault says that something failed for a reason on this worker, such as
	// a damaged database, that another worker may not have.
	WorkerFault bool

	CatalogDuration  time.Duration
	ScannerDurations map[logging.Scanner]time.Duration // of the adapters that ran
}

// Scan catalogs one image and runs every adapter on it. Every failure is stated
// in the report.
//
// @spec SCAN-ORDER-001, SCAN-ORDER-002, SCAN-ORDER-003, SCAN-ORDER-004
// @spec SCAN-CAT-006, SCAN-LOG-001
// @spec SCAN-ORDER-005, SCAN-ORDER-006, SCAN-ORDER-007, SCAN-ORDER-008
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
	cataloged := s.guardedCatalog(ctx, r)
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

	report.Adapters = make([]result.AdapterReport, len(s.adapters))
	durations := make([]time.Duration, len(s.adapters))
	ran := make([]bool, len(s.adapters))
	causes := make([]cause, len(s.adapters))
	var wait sync.WaitGroup
	for i, a := range s.adapters {
		report.Configured = append(report.Configured, string(a.name()))
		base := a.declare(r)
		if a.needsCatalog() && cataloged.cause != causeNone {
			report.Adapters[i] = base
			report.Adapters[i].Status, report.Adapters[i].Detail = result.StatusNotRun, "cataloging did not succeed"
			continue
		}
		announce(logging.StageScanner, a.name())
		ran[i] = true
		wait.Add(1)
		began := time.Now()
		finish := func(got result.AdapterReport, why cause) {
			defer wait.Done()
			report.Adapters[i], causes[i] = ended(ctx, got, why)
			durations[i] = time.Since(began)
			s.logStage(r, logging.StageScanner, a.name(), causes[i], durations[i])
		}
		s.config.Log.GoOr("scanning.adapter", func() {
			got := base
			why := a.run(ctx, s, r, cataloged, &got)
			finish(got, why)
		}, func() { finish(base, causePanicked) })
	}
	wait.Wait()
	for i, a := range s.adapters {
		if ran[i] {
			report.ScannerDurations[a.name()] = durations[i]
		}
		// A scanner given a damaged database fails like any other tool, so a
		// failure is followed by a look at what the scanner was given.
		if isWorkerCause(causes[i]) ||
			report.Adapters[i].Status == result.StatusFailed && !a.databasesReadable(ctx, r.Snapshot) {
			report.WorkerFault = true
		}
	}
	return report
}

// isWorkerCause reports whether a step failed for a reason on this worker.
func isWorkerCause(why cause) bool {
	return why == causeUnavailable || why == causeInternal || why == causeDatabaseUnreadable
}

var errorCodes = map[cause]logging.ErrorCode{
	causeUnavailable:        logging.ErrorToolUnavailable,
	causeExitNonZero:        logging.ErrorToolExitNonZero,
	causeKilled:             logging.ErrorToolKilled,
	causeStepTimeout:        logging.ErrorToolTimeout,
	causeScanTimeout:        logging.ErrorToolTimeout,
	causeOutputTooLarge:     logging.ErrorToolOutputTooLarge,
	causeOutputInvalid:      logging.ErrorToolOutputInvalid,
	causeNoEvidence:         logging.ErrorToolOutputInvalid,
	causePanicked:           logging.ErrorPanic,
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

// guardedCatalog is the cataloger step, with a panic in it turned into a failed
// step: the report is built from what the image and Syft supply.
//
// @spec SCAN-ORDER-009
func (s *Scanner) guardedCatalog(ctx context.Context, r Request) (out cataloging) {
	defer func() {
		if recover() == nil {
			return
		}
		s.config.Log.Panicked(logging.InternalErrorEvent{
			Site: "scanning.catalog", CorrelationID: r.CorrelationID, ScanID: r.ScanID, Attempt: r.Attempt,
		})
		out = cataloging{cause: causePanicked}
		out.report = result.CatalogerReport{Status: result.StatusFailed, Version: s.syft.version}
	}()
	return s.catalogStep(ctx, r)
}

// catalog runs the cataloger step under its time limit. If any part fails, the
// step gives nothing but its failure.
//
// @spec SCAN-CAT-005, SCAN-CAT-009
func (s *Scanner) catalog(ctx context.Context, r Request) cataloging {
	step, cancel := context.WithTimeout(ctx, s.syft.limits.Time)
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
	out.cause, out.report.Version = why, s.syft.version
	return out
}

// assemble catalogs the image and builds the cataloger report.
//
// @spec SCAN-CAT-001, SCAN-CAT-002, SCAN-CAT-004, SCAN-CAT-012, SCAN-IDX-007, SCAN-JAVA-005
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

	syft, why := s.runTool(ctx, r, s.syft, formatSyft, func(ws workspace) (command, error) {
		return syftScan(s.syft.tool, ws, r.Layout)
	})
	if why != causeNone {
		return out, why
	}
	data, err := os.ReadFile(syft)
	if err != nil {
		return out, causeOutputInvalid
	}
	document, err := decodeSyft(data)
	if err != nil {
		return out, causeOutputInvalid
	}
	identified, err := identifyJava(ctx, &document, data, r.Snapshot)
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
	out.catalog, err = readSyft(ctx, document, layers, emptyRPMDatabases(ctx, index, r.Scratch)...)
	if err != nil {
		return out, causeOutputInvalid
	}

	out.unconfirmed = identified.unconfirmed
	out.syftJSON = filepath.Join(r.Scratch, "syft.json")
	if err := os.WriteFile(out.syftJSON, identified.sbom, 0o600); err != nil {
		return out, causeInternal
	}
	converted, why := s.runTool(ctx, r, s.syft, formatCycloneDX, func(ws workspace) (command, error) {
		return syftConvert(s.syft.tool, ws, out.syftJSON)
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

// runTool runs one tool, confined, in a workspace of its own and returns its
// output file.
//
// @spec SCAN-CONF-001, SCAN-CONF-002, SCAN-CONF-006, SCAN-RUN-014
func (s *Scanner) runTool(ctx context.Context, r Request, b *binary, f format, build func(workspace) (command, error)) (string, cause) {
	ws, err := newWorkspace(r.Scratch)
	if err != nil {
		return "", causeInternal
	}
	c, err := build(ws)
	if err != nil {
		return "", causeInternal
	}
	c.log = s.config.Log
	// A file that is not the one verified is not run.
	if !b.unchanged() {
		return "", causeUnavailable
	}
	c.path, c.args, err = s.config.Confiner.Wrap(c.path, c.args, Confinement{
		Execute: b.tool.Path, ReadOnly: c.reads, ReadWrite: []string{ws.root},
	})
	if err != nil {
		return "", causeUnavailable
	}
	return c.output, execute(ctx, c, f, b.limits)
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
func ended(ctx context.Context, report result.AdapterReport, why cause) (result.AdapterReport, cause) {
	if why != causeNone && ctx.Err() != nil {
		why = causeScanTimeout
	}
	report.Status, report.Timeout, report.Detail = adapterOutcome(why)
	if why != causeNone {
		report.OS, report.Packages, report.Findings = result.AdapterOS{}, nil, nil
	}
	return report, why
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
