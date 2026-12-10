// Package scanning runs Syft, Grype, and Trivy against one image and turns what
// they produce into the cataloger and adapter reports.
package scanning

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/envconf"
	"github.com/tgrecojr/whalewatch/internal/logging"
)

// Tool is one scanning tool's binary.
type Tool struct {
	Path   string // absolute
	SHA256 string // hex digest of the binary
}

// Limits bounds one step.
type Limits struct {
	Time        time.Duration
	OutputBytes int64
}

// Config is what the operator sets, and what the worker process supplies.
type Config struct {
	Syft, Grype, Trivy                      Tool
	CatalogLimits, GrypeLimits, TrivyLimits Limits
	Log                                     *logging.Logger
	// Confiner confines every tool run. It is required.
	Confiner Confiner
}

// ToolError is a problem with one tool, "syft", "grype", or "trivy".
type ToolError struct {
	Tool string
	Err  error
}

func (e *ToolError) Error() string { return e.Tool + ": " + e.Err.Error() }
func (e *ToolError) Unwrap() error { return e.Err }

// FailedTools names the tools an error from New is about.
func FailedTools(err error) []string {
	var names []string
	var walk func(error)
	walk = func(err error) {
		switch e := err.(type) { //nolint:errorlint // walking a tree of joined errors
		case interface{ Unwrap() []error }:
			for _, inner := range e.Unwrap() {
				walk(inner)
			}
		case *ToolError:
			names = append(names, e.Tool)
		}
	}
	walk(err)
	return names
}

// ReadConfig reads each tool's path, expected digest, and limits through r, with
// the defaults the scanning design gives. Problems are left in r. The logger and
// the confiner are not set.
//
// @spec SCAN-CFG-001, SCAN-CFG-002
func ReadConfig(r *envconf.Reader) Config {
	tool := func(name string) Tool {
		return Tool{
			Path:   r.String("WHALEWATCH_"+name+"_PATH", "/usr/local/bin/"+strings.ToLower(name)),
			SHA256: r.Required("WHALEWATCH_" + name + "_SHA256"),
		}
	}
	limits := func(name string, t time.Duration, out int64) Limits {
		return Limits{
			Time:        r.Duration("WHALEWATCH_"+name+"_TIME_LIMIT", t),
			OutputBytes: r.Size("WHALEWATCH_"+name+"_OUTPUT_LIMIT", out),
		}
	}
	return Config{
		Syft: tool("SYFT"), Grype: tool("GRYPE"), Trivy: tool("TRIVY"),
		CatalogLimits: limits("CATALOG", 4*time.Minute, 512<<20),
		GrypeLimits:   limits("GRYPE", 2*time.Minute, 256<<20),
		TrivyLimits:   limits("TRIVY", 2*time.Minute, 256<<20),
	}
}

// binary is one tool as a Scanner runs it: verified once, and compared with
// what was verified before every run.
type binary struct {
	name    string
	tool    Tool
	limits  Limits
	asking  []string // the arguments that ask for the version
	version string
	// verified is the file whose digest was checked.
	verified os.FileInfo
}

// Scanner scans images with tools it has verified.
type Scanner struct {
	config   Config
	syft     *binary
	adapters []adapter
	// catalogStep is the cataloger step, which a test may replace.
	catalogStep func(context.Context, Request) cataloging
}

// Versions are the versions of the tools a Scanner runs.
type Versions struct{ Syft, Grype, Trivy string }

// Versions reports what was read from the tools when the Scanner was made.
//
// @spec SCAN-RUN-012
func (s *Scanner) Versions() Versions {
	versions := map[string]string{}
	for _, a := range s.adapters {
		versions[string(a.name())] = a.tool().version
	}
	return Versions{Syft: s.syft.version, Grype: versions[grypeName], Trivy: versions[trivyName]}
}

// New verifies the tools and returns a Scanner. A worker that gets an error here
// does not start.
//
// @spec SCAN-RUN-001, SCAN-RUN-002, SCAN-RUN-009, SCAN-RUN-011, SCAN-RUN-013
// @spec SCAN-CONF-004, SCAN-ORDER-007
func New(config Config) (*Scanner, error) {
	s := &Scanner{
		config: config,
		syft: &binary{name: "syft", tool: config.Syft, limits: config.CatalogLimits,
			asking: []string{"version", "-o", "json", "-c"}},
		adapters: []adapter{newGrypeAdapter(config), newTrivyAdapter(config)},
	}
	s.catalogStep = s.catalog
	var problems []error
	if config.Log == nil {
		problems = append(problems, errors.New("a logger is required"))
	}
	if config.Confiner == nil {
		problems = append(problems, errors.New("a confiner is required"))
	}
	binaries := []*binary{s.syft}
	for _, a := range s.adapters {
		binaries = append(binaries, a.tool())
	}
	for _, b := range binaries {
		if b.limits.Time <= 0 || b.limits.OutputBytes <= 0 {
			problems = append(problems, &ToolError{Tool: b.name, Err: errors.New("a time limit and an output size limit are required")})
		}
		// A binary is run only once it is known to be the one named.
		err := b.verify()
		if err == nil {
			b.version, err = b.tool.version(b.asking...)
		}
		if err != nil {
			problems = append(problems, &ToolError{Tool: b.name, Err: err})
		}
	}
	if err := errors.Join(problems...); err != nil {
		return nil, err
	}
	return s, nil
}

// verify checks that the binary is the one the operator named, and remembers
// which file that was.
func (b *binary) verify() error {
	if !filepath.IsAbs(b.tool.Path) {
		return fmt.Errorf("the path %q is not absolute", b.tool.Path)
	}
	file, err := os.Open(b.tool.Path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return err
	}
	if got := hex.EncodeToString(digest.Sum(nil)); !strings.EqualFold(got, b.tool.SHA256) {
		return fmt.Errorf("the digest of %s is %s, not the configured one", b.tool.Path, got)
	}
	// The identity is that of the file that was read, whatever the path names now.
	b.verified, err = file.Stat()
	return err
}

// unchanged reports whether the file at the tool's path is still the one whose
// digest was checked. It cannot rule out a file swapped in the instant before
// the kernel opens it; see "The binary that runs" in the scanning design.
//
// @spec SCAN-RUN-013, SCAN-RUN-014
func (b *binary) unchanged() bool {
	now, err := os.Stat(b.tool.Path)
	if err != nil || b.verified == nil {
		return false
	}
	return os.SameFile(b.verified, now) && now.Size() == b.verified.Size() &&
		now.ModTime().Equal(b.verified.ModTime()) && changeTime(now).Equal(changeTime(b.verified))
}
