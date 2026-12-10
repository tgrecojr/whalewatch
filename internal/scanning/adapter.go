package scanning

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// adapter is one vulnerability scanner as a scan runs it. A scan knows its
// adapters only through this: it names none of them.
//
// @spec SCAN-ORDER-007
type adapter interface {
	name() logging.Scanner
	tool() *binary
	// declare is what every report of the adapter states, however it ends.
	declare(r Request) result.AdapterReport
	// needsCatalog says whether the adapter reads the cataloger's document, and
	// so cannot run when cataloging did not succeed.
	needsCatalog() bool
	// run runs the scanner and fills the report it is given.
	run(ctx context.Context, s *Scanner, r Request, cataloged cataloging, report *result.AdapterReport) cause
	// databasesReadable says whether the scanner's databases are still usable,
	// as far as can be told without the scanner.
	databasesReadable(ctx context.Context, snapshot string) bool
}

const (
	grypeName = "grype"
	trivyName = "trivy"
)

// grypeAdapter matches the cataloger's document and judges support and coverage.
type grypeAdapter struct{ binary *binary }

func newGrypeAdapter(config Config) adapter {
	return grypeAdapter{&binary{name: grypeName, tool: config.Grype, limits: config.GrypeLimits,
		asking: []string{"version", "-o", "json", "-c"}}}
}

func (a grypeAdapter) name() logging.Scanner { return logging.ScannerGrype }
func (a grypeAdapter) tool() *binary         { return a.binary }
func (a grypeAdapter) needsCatalog() bool    { return true }

// @spec SCAN-FIELD-001, SCAN-FIELD-002, RESULT-INPUT-009, RESULT-SUPP-006
func (a grypeAdapter) declare(r Request) result.AdapterReport {
	return result.AdapterReport{
		Scanner: grypeName, Version: a.binary.version, ClaimsCoverage: true,
		Databases: []result.Database{databaseFromManifest(r.Snapshot, "grype")},
	}
}

func (a grypeAdapter) databasesReadable(ctx context.Context, snapshot string) bool {
	db, err := openGrypeDB(context.WithoutCancel(ctx), snapshot)
	if err != nil {
		return false
	}
	db.close()
	return true
}

// @spec SCAN-GRYPE-004, SCAN-COV-006, SCAN-JUDGE-005, SCAN-JUDGE-006
func (a grypeAdapter) run(ctx context.Context, s *Scanner, r Request, cataloged cataloging, report *result.AdapterReport) cause {
	output, why := s.runTool(ctx, r, a.binary, formatGrype, func(ws workspace) (command, error) {
		return grypeScan(a.binary.tool, ws, cataloged.syftJSON, r.Snapshot)
	})
	if why != causeNone {
		return why
	}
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
	if grypeEvidence(data, cataloged.report.OS, report.Databases[0]) != nil {
		return causeNoEvidence
	}
	var supportErr, coverageErr error
	report.OS, supportErr = db.support(ctx, cataloged.report.OS, r.StartedAt)
	report.Packages, coverageErr = db.coverage(ctx, cataloged.catalog, cataloged.unconfirmed)
	if errors.Join(supportErr, coverageErr) != nil {
		return causeDatabaseUnreadable
	}
	return causeNone
}

// trivyAdapter scans the image itself, whether or not cataloging succeeded.
type trivyAdapter struct{ binary *binary }

func newTrivyAdapter(config Config) adapter {
	return trivyAdapter{&binary{name: trivyName, tool: config.Trivy, limits: config.TrivyLimits,
		asking: []string{"--version", "-f", "json", "--config"}}}
}

func (a trivyAdapter) name() logging.Scanner { return logging.ScannerTrivy }
func (a trivyAdapter) tool() *binary         { return a.binary }
func (a trivyAdapter) needsCatalog() bool    { return false }

// @spec SCAN-FIELD-002, RESULT-INPUT-009, RESULT-SUPP-006
func (a trivyAdapter) declare(r Request) result.AdapterReport {
	return result.AdapterReport{
		Scanner: trivyName, Version: a.binary.version,
		Databases: []result.Database{
			databaseFromManifest(r.Snapshot, "trivy"),
			databaseFromManifest(r.Snapshot, "trivy-java"),
		},
	}
}

func (a trivyAdapter) databasesReadable(_ context.Context, snapshot string) bool {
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

// @spec SCAN-FIELD-007, SCAN-JUDGE-007
func (a trivyAdapter) run(ctx context.Context, s *Scanner, r Request, cataloged cataloging, report *result.AdapterReport) cause {
	output, why := s.runTool(ctx, r, a.binary, formatTrivy, func(ws workspace) (command, error) {
		return trivyScan(a.binary.tool, ws, r.Layout, r.Snapshot)
	})
	if why != causeNone {
		return why
	}
	data, err := os.ReadFile(output)
	if err != nil {
		return causeOutputInvalid
	}
	// An image whose layers cannot be listed cannot be shown to be the one read.
	image, config, err := readImage(r.Layout)
	if err != nil {
		return causeImageUnreadable
	}
	layers := layerDigests{}
	for _, l := range image {
		layers[l.diffID] = l.Digest
	}
	got, err := readTrivy(data, cataloged.report, layers)
	if err != nil {
		return causeOutputInvalid
	}
	if trivyEvidence(data, config.RootFS.DiffIDs) != nil {
		return causeNoEvidence
	}
	report.OS, report.Packages, report.Findings = got.os, got.packages, got.findings
	return causeNone
}
