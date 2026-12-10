//go:build integration

// Tests against the real tools: go test -tags integration ./internal/scanning

package scanning

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func realTool(t *testing.T, name string) Tool {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s is not installed", name)
	}
	return Tool{Path: path}
}

// yamlValues flattens the tools' YAML dumps to dotted keys. It reads only what
// they print: nested maps by indentation, scalars, and lists of scalars. A key
// printed with no value has the empty string.
func yamlValues(dump string) map[string]string {
	values := map[string]string{}
	var keys []string
	var indents []int
	for line := range strings.Lines(dump) {
		text := strings.TrimSpace(line)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if item, isItem := strings.CutPrefix(text, "- "); isItem {
			key := strings.Join(keys, ".")
			values[key] = strings.TrimSpace(values[key] + " " + strings.Trim(item, `'"`))
			continue
		}
		for len(indents) > 0 && indents[len(indents)-1] >= indent {
			keys, indents = keys[:len(keys)-1], indents[:len(indents)-1]
		}
		key, value, found := strings.Cut(text, ":")
		if !found {
			continue
		}
		keys, indents = append(keys, key), append(indents, indent)
		values[strings.Join(keys, ".")] = strings.Trim(strings.TrimSpace(value), `'"`)
	}
	return values
}

func effective(t *testing.T, cmd command, args ...string) string {
	t.Helper()
	run := exec.Command(cmd.path, args...)
	run.Env, run.Dir = cmd.env, cmd.dir
	out, err := run.Output()
	if err != nil {
		t.Fatalf("%s %v: %v", cmd.path, args, err)
	}
	return string(out)
}

func expect(t *testing.T, dump string, want map[string]string) {
	t.Helper()
	got := yamlValues(dump)
	for key, value := range want {
		if effective, stated := got[key]; !stated {
			t.Errorf("the effective configuration has no %s", key)
		} else if effective != value {
			t.Errorf("effective %s is %q, want %q", key, effective, value)
		}
	}
}

// Syft accepts every setting, the two nested archive limits among them. Those
// limits are a provisional baseline; see TestNestedArchiveLimits.
//
// @spec SCAN-SET-001, SCAN-SET-004, SCAN-SET-005, SCAN-SET-006
func TestSyftEffectiveSettings(t *testing.T) {
	cmd, err := syftScan(realTool(t, "syft"), mustWorkspace(t, t.TempDir()), "/scan/image")
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(filepath.Dir(cmd.output), "none")
	for i, arg := range cmd.args {
		if arg == "-c" {
			config = cmd.args[i+1]
		}
	}
	dump := effective(t, cmd, "config", "--load", "-c", config)
	expect(t, dump, map[string]string{
		"check-for-app-update":                    "false",
		"package.nested-archive-max-depth":        "-1",
		"package.nested-archive-max-memory-bytes": "134217728",
		"package.nested-archive-max-disk-bytes":   "4294967296",
		"unknowns.remove-when-packages-defined":   "false",
		"select-catalogers":                       "-dotnet-packages-lock-cataloger",
		// Defaults relied on: nothing is looked up on the network, no path is
		// left out, and a binary an OS package owns is not listed twice.
		"java.use-network":                            "",
		"golang.search-remote-licenses":               "",
		"javascript.search-remote-licenses":           "",
		"python.search-remote-licenses":               "",
		"exclude":                                     "[]",
		"package.exclude-binary-overlap-by-ownership": "true",
	})
	// No ecosystem, of those above or of a later release, looks anything up.
	for key, value := range yamlValues(dump) {
		name := key[strings.LastIndex(key, ".")+1:]
		if (name == "use-network" || name == "search-remote-licenses") && value != "" && value != "false" {
			t.Errorf("effective %s is %q: Syft would use the network", key, value)
		}
	}
}

// @spec SCAN-SET-002, SCAN-SET-004
func TestGrypeEffectiveSettings(t *testing.T) {
	ws := mustWorkspace(t, t.TempDir())
	cmd, err := grypeScan(realTool(t, "grype"), ws, "/scan/sbom.json", "/snapshots/42")
	if err != nil {
		t.Fatal(err)
	}
	expect(t, effective(t, cmd, "config", "--load", "-c", ws.config), map[string]string{
		"check-for-app-update": "false",
		"db.auto-update":       "false",
		"db.validate-age":      "false",
		"db.cache-dir":         "/snapshots/42/grype",
		// Left at their defaults: nothing is filtered, built-in rules stay on.
		"only-fixed":             "false",
		"only-notfixed":          "false",
		"match.java.using-cpes":  "false",
		"match.stock.using-cpes": "true",
		// Defaults relied on: no match is ignored, no path is left out, and
		// nothing is looked up on the network.
		"ignore":                  "[]",
		"ignore-wontfix":          "",
		"exclude":                 "[]",
		"external-sources.enable": "false",
	})
}

// @spec SCAN-SET-003, SCAN-SET-004, SCAN-SET-006
func TestTrivyEffectiveSettings(t *testing.T) {
	ws := mustWorkspace(t, t.TempDir())
	cmd, err := trivyScan(realTool(t, "trivy"), ws, "/scan/image", "/snapshots/42")
	if err != nil {
		t.Fatal(err)
	}
	// Writes the effective configuration to trivy-default.yaml in its directory.
	effective(t, cmd, "image", "--config", ws.config, "--generate-default-config")
	dump, err := os.ReadFile(filepath.Join(ws.work, "trivy-default.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	expect(t, string(dump), map[string]string{
		"cache.backend":                      "memory",
		"cache.dir":                          "/snapshots/42/trivy",
		"db.skip-update":                     "true",
		"db.java-skip-update":                "true",
		"vulnerability.skip-vex-repo-update": "true",
		"scan.offline":                       "true",
		"scan.skip-version-check":            "true",
		"scan.disable-telemetry":             "true",
		"scan.scanners":                      "vuln",
		"scan.skip-files":                    "**/packages.lock.json **/packages.config",
		"list-all-pkgs":                      "true",
		// Left at its default.
		"scan.detection-priority": "precise",
		// Defaults relied on: every severity and every fix status is reported,
		// for OS and library packages alike, and no directory is skipped.
		"severity":                     "UNKNOWN LOW MEDIUM HIGH CRITICAL",
		"vulnerability.ignore-unfixed": "false",
		"vulnerability.ignore-status":  "[]",
		"pkg.types":                    "os library",
		"scan.skip-dirs":               "[]",
	})
}
