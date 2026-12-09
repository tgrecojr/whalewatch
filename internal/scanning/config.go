// Package scanning runs Syft, Grype, and Trivy against one image and turns what
// they produce into the cataloger and adapter reports.
package scanning

import (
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

// Config is what the operator sets.
type Config struct {
	Syft, Grype, Trivy                      Tool
	CatalogLimits, GrypeLimits, TrivyLimits Limits
	Log                                     *logging.Logger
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
// the defaults the scanning design gives. Problems are left in r. The logger is not
// set.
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

// Scanner scans images with tools it has verified.
type Scanner struct {
	config   Config
	versions struct{ syft, grype, trivy string }
}

// Versions are the versions of the tools a Scanner runs.
type Versions struct{ Syft, Grype, Trivy string }

// Versions reports what was read from the tools when the Scanner was made.
//
// @spec SCAN-RUN-012
func (s *Scanner) Versions() Versions {
	return Versions{Syft: s.versions.syft, Grype: s.versions.grype, Trivy: s.versions.trivy}
}

// New verifies the tools and returns a Scanner. A worker that gets an error here
// does not start.
//
// @spec SCAN-RUN-001, SCAN-RUN-002, SCAN-RUN-009, SCAN-RUN-011
func New(config Config) (*Scanner, error) {
	s := &Scanner{config: config}
	var problems []error
	if config.Log == nil {
		problems = append(problems, errors.New("a logger is required"))
	}
	for _, step := range []struct {
		name    string
		tool    Tool
		limits  Limits
		asking  []string // the arguments that ask for the version
		version *string
	}{
		{"syft", config.Syft, config.CatalogLimits, []string{"version", "-o", "json", "-c"}, &s.versions.syft},
		{"grype", config.Grype, config.GrypeLimits, []string{"version", "-o", "json", "-c"}, &s.versions.grype},
		{"trivy", config.Trivy, config.TrivyLimits, []string{"--version", "-f", "json", "--config"}, &s.versions.trivy},
	} {
		if step.limits.Time <= 0 || step.limits.OutputBytes <= 0 {
			problems = append(problems, &ToolError{Tool: step.name, Err: errors.New("a time limit and an output size limit are required")})
		}
		// A binary is run only once it is known to be the one named.
		err := step.tool.verify()
		if err == nil {
			*step.version, err = step.tool.version(step.asking...)
		}
		if err != nil {
			problems = append(problems, &ToolError{Tool: step.name, Err: err})
		}
	}
	if err := errors.Join(problems...); err != nil {
		return nil, err
	}
	return s, nil
}

// verify checks that the binary is the one the operator named.
func (t Tool) verify() error {
	if !filepath.IsAbs(t.Path) {
		return fmt.Errorf("the path %q is not absolute", t.Path)
	}
	file, err := os.Open(t.Path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return err
	}
	if got := hex.EncodeToString(digest.Sum(nil)); !strings.EqualFold(got, t.SHA256) {
		return fmt.Errorf("the digest of %s is %s, not the configured one", t.Path, got)
	}
	return nil
}
