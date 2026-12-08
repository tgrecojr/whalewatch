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
}

// Scanner scans images with tools it has verified.
type Scanner struct {
	config Config
}

// New verifies the tools and returns a Scanner. A worker that gets an error here
// does not start.
//
// @spec SCAN-RUN-001, SCAN-RUN-002, SCAN-RUN-009
func New(config Config) (*Scanner, error) {
	var problems []error
	for _, step := range []struct {
		name   string
		tool   Tool
		limits Limits
	}{
		{"syft", config.Syft, config.CatalogLimits},
		{"grype", config.Grype, config.GrypeLimits},
		{"trivy", config.Trivy, config.TrivyLimits},
	} {
		if step.limits.Time <= 0 || step.limits.OutputBytes <= 0 {
			problems = append(problems, fmt.Errorf("%s: a time limit and an output size limit are required", step.name))
		}
		if err := step.tool.verify(); err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", step.name, err))
		}
	}
	if err := errors.Join(problems...); err != nil {
		return nil, err
	}
	return &Scanner{config: config}, nil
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
