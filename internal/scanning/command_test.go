package scanning

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	layout   = "/scan/image"
	sbomPath = "/scan/catalog/syft.json"
	snapshot = "/snapshots/42"
)

var fakeTools = Tool{Path: "/opt/tools/bin"}

func mustWorkspace(t *testing.T, scratch string) workspace {
	t.Helper()
	ws, err := newWorkspace(scratch)
	if err != nil {
		t.Fatal(err)
	}
	return ws
}

// built is every tool command, each in its own workspace.
func built(t *testing.T) map[string]struct {
	ws  workspace
	cmd command
} {
	t.Helper()
	scratch := t.TempDir()
	makers := map[string]func(workspace) (command, error){
		"syft":    func(ws workspace) (command, error) { return syftScan(fakeTools, ws, layout) },
		"convert": func(ws workspace) (command, error) { return syftConvert(fakeTools, ws, sbomPath) },
		"grype":   func(ws workspace) (command, error) { return grypeScan(fakeTools, ws, sbomPath, snapshot) },
		"trivy":   func(ws workspace) (command, error) { return trivyScan(fakeTools, ws, layout, snapshot) },
	}
	all := map[string]struct {
		ws  workspace
		cmd command
	}{}
	for name, makeCommand := range makers {
		ws := mustWorkspace(t, scratch)
		cmd, err := makeCommand(ws)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		all[name] = struct {
			ws  workspace
			cmd command
		}{ws, cmd}
	}
	return all
}

// @spec SCAN-RUN-004
func TestEachRunGetsNewEmptyDirectoriesInScratch(t *testing.T) {
	scratch := t.TempDir()
	first, second := mustWorkspace(t, scratch), mustWorkspace(t, scratch)
	seen := map[string]bool{}
	for _, ws := range []workspace{first, second} {
		for _, dir := range []string{ws.work, ws.home, ws.tmp} {
			if seen[dir] {
				t.Errorf("%s is used twice", dir)
			}
			seen[dir] = true
			if rel, err := filepath.Rel(scratch, dir); err != nil || !filepath.IsLocal(rel) {
				t.Errorf("%s is not inside the scratch directory", dir)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Errorf("%s is not an empty directory: %v %v", dir, entries, err)
			}
		}
		for _, file := range []string{ws.output, ws.config, ws.ignore} {
			if rel, err := filepath.Rel(scratch, file); err != nil || !filepath.IsLocal(rel) {
				t.Errorf("%s is not inside the scratch directory", file)
			}
			if filepath.Dir(file) == ws.work {
				t.Errorf("%s is in the working directory", file)
			}
		}
	}
	if first.output == second.output {
		t.Error("two runs share an output file")
	}
}

// The arguments are exactly these: paths the worker chose, and nothing that came
// from inside the image.
//
// @spec SCAN-RUN-001, SCAN-RUN-003, SCAN-RUN-007, SCAN-TRIVY-001
func TestArguments(t *testing.T) {
	all := built(t)
	want := map[string]func(workspace) []string{
		"syft": func(ws workspace) []string {
			return []string{"scan", "oci-dir:" + layout, "-c", ws.config, "-q", "-o", "syft-json=" + ws.output}
		},
		"convert": func(ws workspace) []string {
			return []string{"convert", sbomPath, "-c", ws.config, "-q", "-o", "cyclonedx-json=" + ws.output}
		},
		"grype": func(ws workspace) []string {
			return []string{"sbom:" + sbomPath, "-c", ws.config, "-q", "-o", "json", "--file", ws.output}
		},
		"trivy": func(ws workspace) []string {
			return []string{"image", "--input", layout, "--config", ws.config, "--ignorefile", ws.ignore,
				"--format", "json", "--quiet", "-o", ws.output}
		},
	}
	for name, run := range all {
		if got := run.cmd.args; !slices.Equal(got, want[name](run.ws)) {
			t.Errorf("%s arguments\n got %q\nwant %q", name, got, want[name](run.ws))
		}
		if run.cmd.path != fakeTools.Path {
			t.Errorf("%s runs %q", name, run.cmd.path)
		}
		if run.cmd.dir != run.ws.work || run.cmd.output != run.ws.output {
			t.Errorf("%s: directory %q output %q do not match its workspace", name, run.cmd.dir, run.cmd.output)
		}
	}
}

// @spec SCAN-RUN-005
// @spec RESULT-ADAPT-001
func TestEnvironmentInheritsNothing(t *testing.T) {
	t.Setenv("GRYPE_ONLY_FIXED", "true")
	t.Setenv("TRIVY_SEVERITY", "CRITICAL")
	t.Setenv("SYFT_EXCLUDE", "**")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "not-a-real-value")
	for name, run := range built(t) {
		got := slices.Sorted(slices.Values(run.cmd.env))
		want := []string{"HOME=" + run.ws.home, "TMPDIR=" + run.ws.tmp}
		if !slices.Equal(got, want) {
			t.Errorf("%s environment %q, want %q", name, got, want)
		}
	}
}

func configOf(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	// Written as JSON, which the tools read as YAML.
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return config
}

// wantConfigs is the whole of each tool's configuration file.
var wantConfigs = map[string]string{
	// unknowns.remove-when-packages-defined: a file that yields some packages
	// keeps its read errors.
	//
	// package.nested-archive-max-memory-bytes (134217728, 128 MiB) and
	// -max-disk-bytes (4294967296, 4 GiB) are PROVISIONAL. See
	// TestNestedArchiveLimits for where they come from, and revisit them after
	// further baselining.
	"syft": `{"check-for-app-update": false,
		"select-catalogers": ["-dotnet-packages-lock-cataloger"],
		"package": {"nested-archive-max-depth": -1,
			"nested-archive-max-memory-bytes": 134217728,
			"nested-archive-max-disk-bytes": 4294967296},
		"unknowns": {"remove-when-packages-defined": false}}`,
	"convert": `{"check-for-app-update": false}`,
	"grype": `{"check-for-app-update": false,
		"db": {"auto-update": false, "validate-age": false, "cache-dir": "/snapshots/42/grype"}}`,
	"trivy": `{"cache": {"backend": "memory", "dir": "/snapshots/42/trivy"},
		"db": {"skip-update": true, "java-skip-update": true},
		"vulnerability": {"skip-vex-repo-update": true},
		"scan": {"offline": true, "skip-version-check": true, "disable-telemetry": true, "scanners": ["vuln"],
			"skip-files": ["**/packages.lock.json", "**/packages.config"]},
		"list-all-pkgs": true}`,
}

func checkConfig(t *testing.T, name string) {
	t.Helper()
	run := built(t)[name]
	var want map[string]any
	if err := json.Unmarshal([]byte(wantConfigs[name]), &want); err != nil {
		t.Fatal(err)
	}
	if got := configOf(t, run.ws.config); !reflect.DeepEqual(got, want) {
		t.Errorf("%s configuration\n got %v\nwant %v", name, got, want)
	}
}

// @spec SCAN-SET-001, SCAN-RUN-006
// @spec RESULT-INPUT-004, RESULT-ADAPT-005
func TestSyftSettings(t *testing.T) {
	checkConfig(t, "syft")
	checkConfig(t, "convert")
}

// The limits on nested archive content are a first baseline, to be revisited.
//
// Where they come from: Syft 1.57.2 on the 40 public images of
// scripts/benchmark/images.txt, December 2026.
//   - Syft's defaults (2 GiB memory, 100 GiB disk) let tar files of at most
//     6 KiB in golang:1.25-alpine take 3.9 to 4.7 GiB of memory.
//   - 128 MiB brought that image to 0.7 to 0.9 GiB, with the same packages and
//     read errors as the defaults on all 40 images.
//   - 16 MiB lost packages from the Jenkins and Elasticsearch images, so a
//     lower memory limit is not free.
//
// What the baseline does not show: images from real release pipelines, how
// large a legitimate nested archive can be, or the 4 GiB disk limit being
// reached. Further baselining should come back and revisit both values, as
// should a Syft upgrade. Changing this test is expected then; change the design
// (scanning-design.md, "Nested archive limits") with it.
//
// @spec SCAN-SET-005
func TestNestedArchiveLimits(t *testing.T) {
	config := configOf(t, built(t)["syft"].ws.config)
	pkg, _ := config["package"].(map[string]any)
	for key, want := range map[string]float64{
		"nested-archive-max-memory-bytes": 128 << 20,
		"nested-archive-max-disk-bytes":   4 << 30,
	} {
		if pkg[key] != want {
			t.Errorf("%s is %v, want %v", key, pkg[key], want)
		}
	}
}

// Neither tool reads .NET's lockfiles and manifests, which name software that may
// not be in the image.
//
// @spec SCAN-SET-006
func TestDotNetManifestsAreNotRead(t *testing.T) {
	syft := configOf(t, built(t)["syft"].ws.config)
	if got := fmt.Sprint(syft["select-catalogers"]); got != "[-dotnet-packages-lock-cataloger]" {
		t.Errorf("Syft selects catalogers %s", got)
	}
	scan, _ := configOf(t, built(t)["trivy"].ws.config)["scan"].(map[string]any)
	if got := fmt.Sprint(scan["skip-files"]); got != "[**/packages.lock.json **/packages.config]" {
		t.Errorf("Trivy skips %s", got)
	}
}

// @spec SCAN-SET-002, SCAN-RUN-006
// @spec RESULT-ADAPT-001, RESULT-ADAPT-002, RESULT-ADAPT-005
func TestGrypeSettings(t *testing.T) { checkConfig(t, "grype") }

// @spec SCAN-SET-003, SCAN-RUN-006
// @spec RESULT-ADAPT-001, RESULT-ADAPT-002, RESULT-ADAPT-005
func TestTrivySettings(t *testing.T) { checkConfig(t, "trivy") }

// @spec SCAN-RUN-006
// @spec RESULT-ADAPT-001
func TestTrivyGetsAnEmptyIgnoreFile(t *testing.T) {
	run := built(t)["trivy"]
	data, err := os.ReadFile(run.ws.ignore)
	if err != nil || len(strings.TrimSpace(string(data))) != 0 {
		t.Errorf("want an empty ignore file, got %q, %v", data, err)
	}
}
