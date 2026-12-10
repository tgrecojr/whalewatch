package scanning

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// versionScript is a stand-in tool that only states its version.
func versionScript(name string) string {
	field := "version"
	if name == "trivy" {
		field = "Version"
	}
	return "#!/bin/sh\n# " + name + "\necho '{\"" + field + "\": \"1.0.0\"}'\n"
}

// validConfig has three small scripts standing in for the tool binaries.
func validConfig(t *testing.T) Config {
	t.Helper()
	dir := t.TempDir()
	tool := func(name string) Tool {
		path := filepath.Join(dir, name)
		content := []byte(versionScript(name))
		if err := os.WriteFile(path, content, 0o700); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		return Tool{Path: path, SHA256: hex.EncodeToString(sum[:])}
	}
	limits := Limits{Time: time.Minute, OutputBytes: 1 << 20}
	return Config{
		Syft: tool("syft"), Grype: tool("grype"), Trivy: tool("trivy"),
		CatalogLimits: limits, GrypeLimits: limits, TrivyLimits: limits,
		Log:      logging.New(logging.Config{Out: io.Discard, Service: logging.ServiceWorker}),
		Confiner: unconfined{},
	}
}

// unconfined runs a tool as it is: the fake tools are shell scripts, which no
// test may confine to themselves.
type unconfined struct{}

func (unconfined) Check() error { return nil }

func (unconfined) Wrap(path string, args []string, _ Confinement) (string, []string, error) {
	return path, args, nil
}

func tools(c *Config) map[string]*Tool {
	return map[string]*Tool{"syft": &c.Syft, "grype": &c.Grype, "trivy": &c.Trivy}
}

// @spec SCAN-RUN-002
func TestToolsMatchingTheirDigestsAreAccepted(t *testing.T) {
	if _, err := New(validConfig(t)); err != nil {
		t.Errorf("a correct configuration was refused: %v", err)
	}
}

// @spec SCAN-RUN-002
func TestChangedBinaryStopsTheWorker(t *testing.T) {
	for _, name := range []string{"syft", "grype", "trivy"} {
		t.Run(name, func(t *testing.T) {
			config := validConfig(t)
			if err := os.WriteFile(tools(&config)[name].Path, []byte("something else"), 0o700); err != nil {
				t.Fatal(err)
			}
			refused(t, config)
		})
	}
}

// refused requires New to reject the configuration.
func refused(t *testing.T, config Config) {
	t.Helper()
	scanner, err := New(config)
	switch {
	case err == nil:
		t.Error("the configuration was accepted")
	case scanner != nil:
		t.Error("a scanner was returned beside the error")
	}
}

// A binary that matches its digest but cannot say its version stops the worker.
//
// @spec SCAN-RUN-011
func TestToolThatGivesNoVersionStopsTheWorker(t *testing.T) {
	for _, name := range []string{"syft", "grype", "trivy"} {
		for what, script := range map[string]string{
			"fails": "#!/bin/sh\nexit 1\n", "says nothing": "#!/bin/sh\n", "says something else": "#!/bin/sh\necho 1.0\n",
		} {
			t.Run(name+" "+what, func(t *testing.T) {
				config := validConfig(t)
				tool := tools(&config)[name]
				if err := os.WriteFile(tool.Path, []byte(script), 0o700); err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256([]byte(script))
				tool.SHA256 = hex.EncodeToString(sum[:])
				refused(t, config)
			})
		}
	}
}

// @spec SCAN-RUN-001
func TestToolPathsMustBeAbsolute(t *testing.T) {
	for _, name := range []string{"syft", "grype", "trivy"} {
		t.Run(name, func(t *testing.T) {
			config := validConfig(t)
			path := tools(&config)[name].Path
			t.Chdir(filepath.Dir(path))
			tools(&config)[name].Path = "./" + filepath.Base(path)
			refused(t, config)
		})
	}
}

// @spec SCAN-RUN-009
func TestIncompleteConfigurationIsRefused(t *testing.T) {
	cases := map[string]func(*Config){
		"no tool path":         func(c *Config) { c.Grype.Path = "" },
		"no logger":            func(c *Config) { c.Log = nil },
		"missing binary":       func(c *Config) { c.Grype.Path += "-absent" },
		"no digest":            func(c *Config) { c.Trivy.SHA256 = "" },
		"no cataloging time":   func(c *Config) { c.CatalogLimits.Time = 0 },
		"no Grype time":        func(c *Config) { c.GrypeLimits.Time = 0 },
		"no Trivy time":        func(c *Config) { c.TrivyLimits.Time = 0 },
		"no cataloging output": func(c *Config) { c.CatalogLimits.OutputBytes = 0 },
		"no Grype output":      func(c *Config) { c.GrypeLimits.OutputBytes = 0 },
		"no Trivy output":      func(c *Config) { c.TrivyLimits.OutputBytes = 0 },
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			config := validConfig(t)
			breakIt(&config)
			refused(t, config)
		})
	}
}
