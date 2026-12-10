package scanning

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// workspace is the new, empty set of directories one tool run gets.
type workspace struct {
	root   string // holds everything below, and is all a run may write
	work   string // working directory
	home   string
	tmp    string
	output string // the file the tool writes
	config string // the configuration file the worker writes
	ignore string // Trivy's ignore file
}

// command is one tool run, fully specified.
type command struct {
	path   string
	args   []string
	env    []string
	dir    string
	output string
	reads  []string // what the run is given to read, besides its workspace
	// log is told of a panic while the run is watched; nil logs nothing.
	log *logging.Logger
}

// newWorkspace creates a workspace inside the scan's scratch directory.
//
// @spec SCAN-RUN-004
func newWorkspace(scratch string) (workspace, error) {
	// The tool runs from its own directory, so every path must be absolute.
	scratch, err := filepath.Abs(scratch)
	if err != nil {
		return workspace{}, err
	}
	root, err := os.MkdirTemp(scratch, "run-")
	if err != nil {
		return workspace{}, err
	}
	ws := workspace{
		root:   root,
		work:   filepath.Join(root, "work"),
		home:   filepath.Join(root, "home"),
		tmp:    filepath.Join(root, "tmp"),
		output: filepath.Join(root, "output"),
		config: filepath.Join(root, "config.yaml"),
		ignore: filepath.Join(root, "ignore"),
	}
	for _, dir := range []string{ws.work, ws.home, ws.tmp} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return workspace{}, err
		}
	}
	return ws, nil
}

// settings is a tool's configuration file. It is written as JSON, which the
// tools read as YAML.
type settings map[string]any

// command writes the configuration file and returns the run. The environment is
// built here and nowhere else, so nothing of the worker's reaches a tool.
//
// @spec SCAN-RUN-005, SCAN-RUN-006
func (ws workspace) command(tool Tool, reads []string, config settings, args ...string) (command, error) {
	data, err := json.Marshal(config)
	if err != nil {
		return command{}, err
	}
	if err := os.WriteFile(ws.config, data, 0o600); err != nil {
		return command{}, err
	}
	return command{
		path:   tool.Path,
		args:   args,
		env:    []string{"HOME=" + ws.home, "TMPDIR=" + ws.tmp},
		dir:    ws.work,
		output: ws.output,
		reads:  reads,
	}, nil
}

// How much nested archive content Syft may hold. Without these a file of a few
// kilobytes can take gigabytes of memory. Both are a provisional baseline to be
// revisited; see "Nested archive limits" in the scanning design.
const (
	nestedArchiveMemory = 128 << 20
	nestedArchiveDisk   = 4 << 30
)

// dotNetManifests name what a build might use, not what is installed.
var dotNetManifests = []string{"**/packages.lock.json", "**/packages.config"}

// syftScan catalogs an image held as an OCI layout.
//
// @spec SCAN-SET-001, SCAN-SET-005, SCAN-SET-006, SCAN-RUN-003, SCAN-RUN-007
// @spec RESULT-INPUT-004, RESULT-INPUT-011, RESULT-ADAPT-005
func syftScan(tool Tool, ws workspace, layout string) (command, error) {
	return ws.command(tool, []string{layout}, settings{
		"check-for-app-update": false,
		"select-catalogers":    []string{"-dotnet-packages-lock-cataloger"},
		"package": settings{
			"nested-archive-max-depth":        -1,
			"nested-archive-max-memory-bytes": nestedArchiveMemory,
			"nested-archive-max-disk-bytes":   nestedArchiveDisk,
		},
		"unknowns": settings{"remove-when-packages-defined": false},
	}, "scan", "oci-dir:"+layout, "-c", ws.config, "-q", "-o", "syft-json="+ws.output)
}

// syftConvert turns Syft's JSON into the CycloneDX document.
func syftConvert(tool Tool, ws workspace, sbom string) (command, error) {
	return ws.command(tool, []string{sbom}, settings{"check-for-app-update": false},
		"convert", sbom, "-c", ws.config, "-q", "-o", "cyclonedx-json="+ws.output)
}

// grypeScan matches Syft's JSON against the snapshot.
//
// @spec SCAN-SET-002
// @spec RESULT-ADAPT-001, RESULT-ADAPT-002, RESULT-ADAPT-005
func grypeScan(tool Tool, ws workspace, sbom, snapshot string) (command, error) {
	return ws.command(tool, []string{sbom, filepath.Join(snapshot, "grype")}, settings{
		"check-for-app-update": false,
		"db": settings{
			"auto-update":  false,
			"validate-age": false,
			"cache-dir":    filepath.Join(snapshot, "grype"),
		},
	}, "sbom:"+sbom, "-c", ws.config, "-q", "-o", "json", "--file", ws.output)
}

// trivyScan scans the image itself against the snapshot.
//
// @spec SCAN-SET-003
// @spec RESULT-ADAPT-001, RESULT-ADAPT-002, RESULT-ADAPT-005
// @spec SCAN-SET-006
func trivyScan(tool Tool, ws workspace, layout, snapshot string) (command, error) {
	if err := os.WriteFile(ws.ignore, nil, 0o600); err != nil {
		return command{}, err
	}
	return ws.command(tool, []string{layout, filepath.Join(snapshot, "trivy")}, settings{
		"cache":         settings{"backend": "memory", "dir": filepath.Join(snapshot, "trivy")},
		"db":            settings{"skip-update": true, "java-skip-update": true},
		"vulnerability": settings{"skip-vex-repo-update": true},
		"scan": settings{
			"offline":            true,
			"skip-version-check": true,
			"disable-telemetry":  true,
			"scanners":           []string{"vuln"},
			"skip-files":         dotNetManifests,
		},
		"list-all-pkgs": true,
	}, "image", "--input", layout, "--config", ws.config, "--ignorefile", ws.ignore,
		"--format", "json", "--quiet", "-o", ws.output)
}
