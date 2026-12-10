package scanning

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/envconf"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// stubAdapter is an adapter that runs no tool.
type stubAdapter struct {
	scanner string
	catalog bool
	ran     func(*result.AdapterReport) cause
}

func (a stubAdapter) name() logging.Scanner { return logging.Scanner(a.scanner) }
func (a stubAdapter) tool() *binary         { return &binary{name: a.scanner, version: "1"} }
func (a stubAdapter) needsCatalog() bool    { return a.catalog }

func (a stubAdapter) declare(Request) result.AdapterReport {
	return result.AdapterReport{Scanner: a.scanner, Version: "1"}
}

func (a stubAdapter) run(_ context.Context, _ *Scanner, _ Request, _ cataloging, report *result.AdapterReport) cause {
	return a.ran(report)
}

func (a stubAdapter) databasesReadable(context.Context, string) bool { return true }

func mustScanner(t *testing.T, config Config) *Scanner {
	t.Helper()
	scanner, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	return scanner
}

// A scan runs whatever adapters it is given, in their order, and names none.
//
// @spec SCAN-ORDER-007, SCAN-ORDER-003
func TestAScanRunsTheAdaptersItIsGiven(t *testing.T) {
	found := func(id string) func(*result.AdapterReport) cause {
		return func(report *result.AdapterReport) cause {
			report.Findings = []result.RawFinding{{ReportedID: id}}
			return causeNone
		}
	}
	for name, c := range map[string]struct {
		syft string
		want []result.Status
	}{
		"cataloging succeeds": {"", []result.Status{result.StatusSucceeded, result.StatusSucceeded, result.StatusFailed}},
		"cataloging fails":    {"exit 3", []result.Status{result.StatusNotRun, result.StatusSucceeded, result.StatusFailed}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStandIn(t)
			if c.syft != "" {
				s.write("syft.scan.sh", c.syft)
			}
			scanner := mustScanner(t, s.config())
			scanner.adapters = []adapter{
				stubAdapter{scanner: "third", catalog: true, ran: found("CVE-3")},
				stubAdapter{scanner: "fourth", ran: found("CVE-4")},
				stubAdapter{scanner: "fifth", ran: func(*result.AdapterReport) cause { return causeExitNonZero }},
			}
			got := scanner.Scan(t.Context(), request(t))
			if want := []string{"third", "fourth", "fifth"}; !slices.Equal(got.Configured, want) {
				t.Errorf("configured %q, want %q", got.Configured, want)
			}
			if len(got.Adapters) != 3 {
				t.Fatalf("adapters %+v", got.Adapters)
			}
			for i, a := range got.Adapters {
				if a.Scanner != got.Configured[i] || a.Status != c.want[i] || a.Version != "1" {
					t.Errorf("adapter %d: %+v, want %s", i, a, c.want[i])
				}
				if kept := len(a.Findings) == 1; kept != (a.Status == result.StatusSucceeded) {
					t.Errorf("%s %s: findings %+v", a.Scanner, a.Status, a.Findings)
				}
				if _, timed := got.ScannerDurations[logging.Scanner(a.Scanner)]; timed != (a.Status != result.StatusNotRun) {
					t.Errorf("%s %s: timed %v", a.Scanner, a.Status, timed)
				}
			}
			if got.WorkerFault {
				t.Error("a worker fault")
			}
		})
	}
}

// @spec SCAN-ORDER-008
func TestAdapterThatPanics(t *testing.T) {
	s := newStandIn(t)
	scanner := mustScanner(t, s.config())
	real := scanner.adapters
	scanner.adapters = []adapter{
		real[0],
		stubAdapter{scanner: "trivy", ran: func(report *result.AdapterReport) cause {
			report.Findings = []result.RawFinding{{ReportedID: "CVE-1"}}
			panic("a document this build did not expect")
		}},
	}
	got := scanner.Scan(t.Context(), request(t))
	if got.Cataloger.Status != result.StatusSucceeded || len(got.SBOM) == 0 {
		t.Errorf("cataloger %s", got.Cataloger.Status)
	}
	if grype := got.Adapters[0]; grype.Status != result.StatusSucceeded || len(grype.Findings) != 1 {
		t.Errorf("grype %+v", grype)
	}
	if trivy := got.Adapters[1]; trivy.Status != result.StatusFailed || trivy.Detail == "" || len(trivy.Findings) != 0 {
		t.Errorf("trivy %+v", trivy)
	}
	if line := s.stages()["trivy"]; line == nil || line["status"] != "FAILED" || line["error_code"] != "PANIC" {
		t.Errorf("trivy stage %v", line)
	}
	if !strings.Contains(s.logged(), `"event":"error.internal"`) {
		t.Error("no error.internal")
	}
	if strings.Contains(s.logged(), "did not expect") {
		t.Error("the panic's value was logged")
	}
}

// @spec SCAN-ORDER-009
func TestCatalogerThatPanics(t *testing.T) {
	s := newStandIn(t)
	scanner := mustScanner(t, s.config())
	scanner.catalogStep = func(context.Context, Request) cataloging { panic("a document this build did not expect") }
	r := request(t)
	s.sees(r)
	got := scanner.Scan(t.Context(), r)
	if c := got.Cataloger; c.Status != result.StatusFailed || len(c.Packages) != 0 || c.Version != "syft-9.9" {
		t.Errorf("cataloger %+v", c)
	}
	if got.SBOM != nil {
		t.Error("an SBOM")
	}
	if got.Adapters[0].Status != result.StatusNotRun || got.Adapters[1].Status != result.StatusSucceeded {
		t.Errorf("adapters %+v", got.Adapters)
	}
	if line := s.stages()["catalog"]; line == nil || line["status"] != "FAILED" || line["error_code"] != "PANIC" {
		t.Errorf("catalog stage %v", line)
	}
	if !strings.Contains(s.logged(), `"event":"error.internal"`) {
		t.Error("no error.internal")
	}
}

// A binary is run only while it is the file whose digest was checked.
//
// @spec SCAN-RUN-013, SCAN-RUN-014, SCAN-ORDER-006
func TestBinaryChangedAfterItWasVerified(t *testing.T) {
	rewrite := func(t *testing.T, path string, content []byte) {
		t.Helper()
		if err := os.WriteFile(path, content, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, change := range map[string]func(t *testing.T, path string, content []byte, was os.FileInfo){
		"other content": func(t *testing.T, path string, content []byte, _ os.FileInfo) {
			rewrite(t, path, append(content, "\n: > \"$dir/ran-changed\"\n"...))
		},
		"another file of the same content": func(t *testing.T, path string, content []byte, was os.FileInfo) {
			rewrite(t, path+".new", content)
			if err := os.Chtimes(path+".new", was.ModTime(), was.ModTime()); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".new", path); err != nil {
				t.Fatal(err)
			}
		},
		// Changed and changed back, with the modification time put back too: only
		// the change time shows it.
		"written and restored": func(t *testing.T, path string, content []byte, was os.FileInfo) {
			rewrite(t, path, []byte("#!/bin/sh\nexit 0\n"))
			rewrite(t, path, content)
			if err := os.Chtimes(path, was.ModTime(), was.ModTime()); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStandIn(t)
			config := s.config()
			scanner := mustScanner(t, config)
			content, err := os.ReadFile(config.Grype.Path)
			if err != nil {
				t.Fatal(err)
			}
			was, err := os.Stat(config.Grype.Path)
			if err != nil {
				t.Fatal(err)
			}
			// A file system's clock is coarser than the calls here are fast.
			time.Sleep(20 * time.Millisecond)
			change(t, config.Grype.Path, content, was)

			r := request(t)
			s.sees(r)
			got := scanner.Scan(t.Context(), r)
			if grype := got.Adapters[0]; grype.Status != result.StatusFailed || len(grype.Findings) != 0 {
				t.Errorf("grype %+v", grype)
			}
			if s.exists("grype.run.started") || s.exists("ran-changed") {
				t.Error("the changed binary was run")
			}
			if line := s.stages()["grype"]; line == nil || line["error_code"] != "TOOL_UNAVAILABLE" {
				t.Errorf("grype stage %v", line)
			}
			if !got.WorkerFault {
				t.Error("not a worker fault")
			}
			if got.Cataloger.Status != result.StatusSucceeded || got.Adapters[1].Status != result.StatusSucceeded {
				t.Errorf("the unchanged tools: cataloger %s, trivy %s", got.Cataloger.Status, got.Adapters[1].Status)
			}
		})
	}
}

// recording notes what each run was confined to, and refuses the tool it is
// told to.
type recording struct {
	mu      sync.Mutex
	runs    []confinedRun
	refuses string
}

type confinedRun struct {
	path  string
	args  []string
	allow Confinement
}

func (c *recording) Check() error { return nil }

func (c *recording) Wrap(path string, args []string, allow Confinement) (string, []string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.runs = append(c.runs, confinedRun{path, args, allow})
	if filepath.Base(path) == c.refuses {
		return "", nil, errors.New("no confinement")
	}
	return path, args, nil
}

// @spec SCAN-CONF-004
func TestNoScannerWithoutAConfiner(t *testing.T) {
	config := validConfig(t)
	config.Confiner = nil
	refused(t, config)
}

// Every run that is given the image, or a document made from it, goes through
// the confiner, which is told the least the run needs.
//
// @spec SCAN-CONF-001, SCAN-CONF-002
func TestEachRunIsConfinedToWhatItNeeds(t *testing.T) {
	s := newStandIn(t)
	config := s.config()
	confiner := &recording{}
	config.Confiner = confiner
	r := request(t)
	got := s.scan(t.Context(), config, r)
	if got.Cataloger.Status != result.StatusSucceeded || got.Adapters[0].Status != result.StatusSucceeded ||
		got.Adapters[1].Status != result.StatusSucceeded {
		t.Fatalf("the scan: %s %+v", got.Cataloger.Status, got.Adapters)
	}
	layout, grypeDB, trivyDB := r.Layout, filepath.Join(r.Snapshot, "grype"), filepath.Join(r.Snapshot, "trivy")
	sbom := filepath.Join(r.Scratch, "syft.json")
	want := map[string][][]string{
		config.Syft.Path:  {{layout}, {sbom}},
		config.Grype.Path: {{sbom, grypeDB}},
		config.Trivy.Path: {{layout, trivyDB}},
	}
	if len(confiner.runs) != 4 {
		t.Fatalf("%d runs were confined, want 4", len(confiner.runs))
	}
	workspaces := map[string]bool{}
	for _, run := range confiner.runs {
		if run.allow.Execute != run.path {
			t.Errorf("%s may execute %q", run.path, run.allow.Execute)
		}
		reads := slices.Clone(run.allow.ReadOnly)
		if !slices.ContainsFunc(want[run.path], func(w []string) bool { return slices.Equal(w, reads) }) {
			t.Errorf("%s may read %q, want one of %q", filepath.Base(run.path), reads, want[run.path])
		}
		if len(run.allow.ReadWrite) != 1 {
			t.Fatalf("%s may write %q", run.path, run.allow.ReadWrite)
		}
		own := run.allow.ReadWrite[0]
		if filepath.Dir(own) != r.Scratch || workspaces[own] {
			t.Errorf("%s writes %q, which is not a directory of its own in the scratch directory", run.path, own)
		}
		workspaces[own] = true
		// The run's own files are inside what it may write.
		for i, arg := range run.args {
			if (arg == "--file" || arg == "-c" || arg == "--config") && i+1 < len(run.args) &&
				!strings.HasPrefix(run.args[i+1], own+string(filepath.Separator)) {
				t.Errorf("%s is given %s %q outside %q", run.path, arg, run.args[i+1], own)
			}
		}
	}
}

// @spec SCAN-CONF-006, SCAN-ORDER-006
func TestRunThatCannotBeConfinedDoesNotRun(t *testing.T) {
	for _, c := range []struct{ tool, started, stage string }{
		{"syft", "syft.scan.started", "catalog"},
		{"grype", "grype.run.started", "grype"},
		{"trivy", "trivy.run.started", "trivy"},
	} {
		t.Run(c.tool, func(t *testing.T) {
			s := newStandIn(t)
			config := s.config()
			config.Confiner = &recording{refuses: c.tool}
			got := s.scan(t.Context(), config, request(t))
			if s.exists(c.started) {
				t.Error("the tool ran unconfined")
			}
			statuses := map[string]result.Status{
				"syft": got.Cataloger.Status, "grype": got.Adapters[0].Status, "trivy": got.Adapters[1].Status,
			}
			if statuses[c.tool] != result.StatusFailed {
				t.Errorf("%s is %s", c.tool, statuses[c.tool])
			}
			if line := s.stages()[c.stage]; line == nil || line["error_code"] != "TOOL_UNAVAILABLE" {
				t.Errorf("stage %v", line)
			}
			if !got.WorkerFault {
				t.Error("not a worker fault")
			}
		})
	}
}

// grypeStating is Grype's document with the statements about its run replaced.
func grypeStating(distro, db string) string {
	return fmt.Sprintf(`{"descriptor": {"name": "grype", "version": "0.122.1", "db": %s}, %s "matches": []}`, db, distro)
}

// Grype exits with success whatever it matched against, so what it states
// about the distribution and the database is checked.
//
// @spec SCAN-JUDGE-005, SCAN-JUDGE-006, SCAN-OSS-009, SCAN-JUDGE-004
func TestGrypeMustStateWhatItMatchedAgainst(t *testing.T) {
	database := func(valid bool, built string) string {
		return fmt.Sprintf(`{"status": {"valid": %v, "built": %q}}`, valid, built)
	}
	sound := database(true, grypeBuilt)
	debian := matchedAs("debian", "12")
	// imageOf is an image of another distribution, with no package.
	imageOf := func(distro string) func(*standIn, *Request) {
		return func(s *standIn, _ *Request) {
			s.write("syft.scan.json", string(syftDocument(distro, "")))
			s.write("syft.convert.json", `{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": []}`)
		}
	}
	for name, c := range map[string]struct {
		document string
		arrange  func(*standIn, *Request)
		want     result.Status
	}{
		"what the cataloger gave it": {document: grypeStating(debian, sound), want: result.StatusSucceeded},
		"the same instant in another zone": {
			document: grypeStating(debian, database(true, "2026-12-08T07:21:43+01:00")), want: result.StatusSucceeded},

		"no matches list": {
			document: `{"descriptor": {"name": "grype", "version": "0.122.1", "db": ` + sound + `}, ` + debian + ` "ignoredMatches": []}`,
			want:     result.StatusFailed},
		"matches that are not a list": {
			document: `{"descriptor": {"name": "grype", "version": "0.122.1", "db": ` + sound + `}, ` + debian + ` "matches": null}`,
			want:     result.StatusFailed},
		"no distribution":      {document: grypeStating("", sound), want: result.StatusFailed},
		"another distribution": {document: grypeStating(matchedAs("ubuntu", "12"), sound), want: result.StatusFailed},
		"another release":      {document: grypeStating(matchedAs("debian", "11"), sound), want: result.StatusFailed},
		"a release cut short":  {document: grypeStating(matchedAs("debian", "1"), sound), want: result.StatusFailed},
		"no release":           {document: grypeStating(matchedAs("debian", ""), sound), want: result.StatusFailed},

		"no database stated":     {document: grypeStating(debian, `{}`), want: result.StatusFailed},
		"a database not valid":   {document: grypeStating(debian, database(false, grypeBuilt)), want: result.StatusFailed},
		"a database built later": {document: grypeStating(debian, database(true, "2026-12-09T06:21:43Z")), want: result.StatusFailed},
		"no build time":          {document: grypeStating(debian, database(true, "")), want: result.StatusFailed},

		// The cataloger's own name for the distribution is not always Grype's.
		"a distribution Grype names otherwise": {
			document: grypeStating(matchedAs("oraclelinux", "9.9"), sound), want: result.StatusSucceeded,
			arrange: imageOf(`{"id": "ol", "versionID": "9.9"}`)},
		"the cataloger's name where Grype has another": {
			document: grypeStating(matchedAs("ol", "9.9"), sound), want: result.StatusFailed,
			arrange: imageOf(`{"id": "ol", "versionID": "9.9"}`)},
		// A distribution the design does not list is one Grype may not know.
		"an unlisted distribution, unstated": {
			document: grypeStating("", sound), want: result.StatusSucceeded,
			arrange: imageOf(`{"id": "gentoo", "versionID": "2.15"}`)},
		"no distribution in the image": {
			document: grypeStating("", sound), want: result.StatusSucceeded,
			arrange: imageOf("")},
		// With no build time to compare, a valid database is what can be asked.
		"a snapshot that does not say when": {
			document: grypeStating(debian, database(true, "2026-12-09T06:21:43Z")), want: result.StatusSucceeded,
			arrange: func(s *standIn, r *Request) {
				if err := os.Remove(filepath.Join(r.Snapshot, "manifest.json")); err != nil {
					s.t.Fatal(err)
				}
			}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStandIn(t)
			r := request(t)
			if c.arrange != nil {
				c.arrange(s, &r)
			}
			s.write("grype.run.json", c.document)
			grype := s.scan(t.Context(), s.config(), r).Adapters[0]
			if grype.Status != c.want {
				t.Fatalf("grype %s (%s), want %s", grype.Status, grype.Detail, c.want)
			}
			if c.want == result.StatusSucceeded {
				return
			}
			if len(grype.Findings) != 0 || len(grype.Packages) != 0 || grype.OS != (result.AdapterOS{}) {
				t.Errorf("a failed adapter kept %+v", grype)
			}
			if line := s.stages()["grype"]; line == nil || line["error_code"] != "TOOL_OUTPUT_INVALID" {
				t.Errorf("grype stage %v", line)
			}
		})
	}
}

// Trivy exits with success on an image it found nothing in, so what shows that
// it read this image is checked.
//
// @spec SCAN-JUDGE-007, SCAN-JUDGE-004
func TestTrivyMustStateTheImageItRead(t *testing.T) {
	const head = `{"SchemaVersion": 2, "Trivy": {"Version": "0.77.0"}, `
	const debian = `"OS": {"Family": "debian", "Name": "12.5"}`
	for name, c := range map[string]struct {
		document string
		want     result.Status
	}{
		"the image, and nothing found": {
			head + `"ArtifactType": "container_image", "Metadata": {` + debian + `, "DiffIDs": ` + diffIDsOfTheImage + `}}`,
			result.StatusSucceeded},
		"the image, and an empty list": {
			head + `"ArtifactType": "container_image", "Metadata": {` + debian + `, "DiffIDs": ` + diffIDsOfTheImage + `}, "Results": []}`,
			result.StatusSucceeded},
		"no artifact type": {
			head + `"Metadata": {` + debian + `, "DiffIDs": ` + diffIDsOfTheImage + `}, "Results": []}`, result.StatusFailed},
		"a file system, not an image": {
			head + `"ArtifactType": "filesystem", "Metadata": {` + debian + `, "DiffIDs": ` + diffIDsOfTheImage + `}, "Results": []}`,
			result.StatusFailed},
		"no layers": {
			head + `"ArtifactType": "container_image", "Metadata": {` + debian + `}, "Results": []}`, result.StatusFailed},
		"an empty list of layers": {
			head + `"ArtifactType": "container_image", "Metadata": {` + debian + `, "DiffIDs": []}, "Results": []}`, result.StatusFailed},
		"another image's layers": {
			head + `"ArtifactType": "container_image", "Metadata": {` + debian + `, "DiffIDs": ["sha256:` + strings.Repeat("0", 64) + `"]}, "Results": []}`,
			result.StatusFailed},
		"a layer too many": {
			head + `"ArtifactType": "container_image", "Metadata": {` + debian + `, "DiffIDs": ` +
				strings.Replace(diffIDsOfTheImage, `]`, `, "sha256:`+strings.Repeat("0", 64)+`"]`, 1) + `}, "Results": []}`,
			result.StatusFailed},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStandIn(t)
			r := request(t)
			document := c.document
			if name == "a layer too many" {
				// The stand-in fills in only the whole list.
				_, config, err := readImage(r.Layout)
				if err != nil || len(config.RootFS.DiffIDs) == 0 {
					t.Fatalf("the image: %v %v", config.RootFS.DiffIDs, err)
				}
				document = strings.Replace(document, strings.TrimSuffix(diffIDsOfTheImage, `]`)+`,`,
					`["`+strings.Join(config.RootFS.DiffIDs, `", "`)+`",`, 1)
			}
			s.write("trivy.run.json", document)
			trivy := s.scan(t.Context(), s.config(), r).Adapters[1]
			if trivy.Status != c.want {
				t.Fatalf("trivy %s (%s), want %s", trivy.Status, trivy.Detail, c.want)
			}
			if c.want == result.StatusSucceeded {
				if trivy.OS.Family != "debian" || len(trivy.Findings) != 0 || len(trivy.Packages) != 0 {
					t.Errorf("trivy %+v", trivy)
				}
				return
			}
			if trivy.OS != (result.AdapterOS{}) {
				t.Errorf("a failed adapter kept %+v", trivy.OS)
			}
			if line := s.stages()["trivy"]; line == nil || line["error_code"] != "TOOL_OUTPUT_INVALID" {
				t.Errorf("trivy stage %v", line)
			}
		})
	}
}

// The layers are compared in order.
//
// @spec SCAN-JUDGE-007
func TestTrivyLayersAreComparedInOrder(t *testing.T) {
	document := func(ids ...string) []byte {
		return fmt.Appendf(nil, `{"ArtifactType": "container_image", "Metadata": {"DiffIDs": ["%s"]}}`, strings.Join(ids, `", "`))
	}
	if err := trivyEvidence(document("a", "b"), []string{"a", "b"}); err != nil {
		t.Error(err)
	}
	for name, stated := range map[string][]string{"reversed": {"b", "a"}, "one short": {"a"}, "one more": {"a", "b", "c"}} {
		if trivyEvidence(document(stated...), []string{"a", "b"}) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if trivyEvidence([]byte(`{"ArtifactType": "container_image", "Metadata": {"DiffIDs": []}}`), nil) == nil {
		t.Error("an image with no layers listed was accepted")
	}
}

// A finding nothing names cannot be merged with any other, or looked up.
//
// @spec SCAN-JUDGE-008, RESULT-ADAPT-009
func TestFindingWithoutAnIDIsNotRead(t *testing.T) {
	for _, vulnerability := range []string{`{"id": ""}`, `{"id": "  "}`, `{"severity": "High"}`} {
		if _, err := readGrype(grypeDocument("", match(vulnerability)), testCatalog); err == nil {
			t.Errorf("grype %s: accepted", vulnerability)
		}
	}
	for _, vulnerability := range []string{
		`{"VulnerabilityID": "", "PkgName": "a", "InstalledVersion": "1"}`,
		`{"VulnerabilityID": " ", "PkgName": "a", "InstalledVersion": "1"}`,
		`{"PkgName": "a", "InstalledVersion": "1", "Severity": "HIGH"}`,
	} {
		document := trivyDocument("", trivyResult("lang-pkgs", "node-pkg", "t", trivyPackage("a", "1", "app/a/package.json"), vulnerability))
		if _, err := readTrivy(document, cataloged(""), testLayers); err == nil {
			t.Errorf("trivy %s: accepted", vulnerability)
		}
	}
}

// @spec SCAN-XLAT-016, RESULT-ADAPT-010, RESULT-FIND-005, RESULT-FIND-007
func TestGrypeFixStates(t *testing.T) {
	for reported, want := range map[string]string{
		"fixed": result.FixFixed, "not-fixed": result.FixNotFixed, "wont-fix": result.FixWontFix,
		"unknown": result.FixUnknown, "": result.FixUnknown, "something-new": result.FixUnknown, "Fixed": result.FixUnknown,
	} {
		vulnerability := fmt.Sprintf(`{"id": "CVE-2021-0001", "fix": {"state": %q}}`, reported)
		got := mustGrype(t, grypeDocument("", match(vulnerability)))
		if len(got) != 1 || got[0].FixState != want || got[0].FixReported != reported {
			t.Errorf("%q became %+v, want %s", reported, got, want)
		}
	}
}

// @spec SCAN-XLAT-016, RESULT-ADAPT-010, RESULT-FIND-006, RESULT-FIND-007
func TestTrivyFixStates(t *testing.T) {
	for reported, want := range map[string]string{
		"fixed": result.FixFixed, "affected": result.FixNotFixed, "fix_deferred": result.FixNotFixed,
		"will_not_fix": result.FixWontFix, "end_of_life": result.FixWontFix,
		"unknown": result.FixUnknown, "under_investigation": result.FixUnknown,
		"": result.FixUnknown, "something_new": result.FixUnknown,
	} {
		vulnerability := fmt.Sprintf(`{"VulnerabilityID": "CVE-2021-0001", "PkgName": "a", "InstalledVersion": "1", "Status": %q}`, reported)
		got := mustTrivy(t, trivyDocument("", trivyResult("lang-pkgs", "node-pkg", "t",
			trivyPackage("a", "1", "app/a/package.json"), vulnerability)), cataloged("")).findings
		if len(got) != 1 || got[0].FixState != want || got[0].FixReported != reported {
			t.Errorf("%q became %+v, want %s", reported, got, want)
		}
	}
}

// A family the design does not list is not taken for an rpm distribution.
//
// @spec SCAN-XLAT-015
func TestTrivyOSPackageTypes(t *testing.T) {
	for family, want := range map[string]string{
		"debian": "deb", "ubuntu": "deb", "alpine": "apk", "wolfi": "apk", "chainguard": "apk", "arch": "alpm",
		"redhat": "rpm", "centos": "rpm", "rocky": "rpm", "alma": "rpm", "oracle": "rpm", "amazon": "rpm",
		"fedora": "rpm", "sles": "rpm", "opensuse": "rpm", "opensuse-leap": "rpm", "opensuse-tumbleweed": "rpm",
		"photon": "rpm", "cbl-mariner": "rpm", "azurelinux": "rpm",
		"gentoo": "gentoo", "nixos": "nixos", "a-family-of-next-year": "a-family-of-next-year",
	} {
		got := located(t, trivyResult("os-pkgs", family, "t", trivyPackage("a", "1", ""), ""), cataloged(family))
		if got.Type != want {
			t.Errorf("an OS package of %s became %q, want %q", family, got.Type, want)
		}
	}
}

// A release that only starts with a number is not that number's release.
//
// @spec SCAN-OSS-006
func TestReleaseThatIsNotANumber(t *testing.T) {
	checkSupport(t, openTestDB(t), []osCase{
		{"debian", "12-custom", result.SupportUnknown, ""},
		{"debian", "12 (bookworm)", result.SupportUnknown, ""},
		{"debian", "12.", result.SupportUnknown, ""},
		{"debian", ".12", result.SupportUnknown, ""},
		{"debian", "v12", result.SupportUnknown, ""},
		{"alpine", "3.22.8_rc1", result.SupportUnknown, ""},
		{"ubuntu", "24.04 LTS", result.SupportUnknown, ""},
		{"debian", "12", result.SupportSupported, "2028-06-30"},
	})
}

// Only Syft's own label says that nothing was identified: the same words in
// another cataloger's error, which can quote a file's name, are an error.
//
// @spec SCAN-CAT-004
func TestOnlyTheLabelerSaysNothingWasIdentified(t *testing.T) {
	files := `[
		{"location": {"path": "/labeled"}, "unknowns": ["unknowns-labeler: no package identified in executable file"]},
		{"location": {"path": "/quoted"},
		 "unknowns": ["java-archive-cataloger: unable to read \"unknowns-labeler: no package identified.jar\""]},
		{"location": {"path": "/said-by-another"}, "unknowns": ["binary-classifier-cataloger: no package identified in executable file"]},
		{"location": {"path": "/labeler-said-more"}, "unknowns": ["unknowns-labeler: unable to read the file"]},
		{"location": {"path": "/twice"}, "unknowns": [
			"apk-db-cataloger: unable to parse line 1", "apk-db-cataloger: unable to parse line 2",
			"dpkg-db-cataloger: unable to parse"]}
	]`
	got := mustSyft(t, syftDocument("", files)).unread
	var entries []string
	for _, item := range got {
		entries = append(entries, item.Path)
	}
	slices.Sort(entries)
	// Each path once for each reason: the two apk errors give one reason.
	want := []string{"/labeler-said-more", "/quoted", "/said-by-another", "/twice", "/twice"}
	if !slices.Equal(entries, want) {
		t.Errorf("unread %q, want %q", entries, want)
	}
}

// @spec SCAN-CAT-012
func TestReadingTheCatalogStopsWhenTimeRunsOut(t *testing.T) {
	document, err := decodeSyft(syftDocument("", `[{"location": {"path": "/a"}, "unknowns": ["x-cataloger: unable"]}]`))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := readSyft(ctx, document, testLayers); err == nil {
		t.Error("read after the scan's time ran out")
	}
}

// @spec SCAN-CFG-001
func TestSettingsAndTheirDefaults(t *testing.T) {
	digests := map[string]string{
		"WHALEWATCH_SYFT_SHA256": "aa", "WHALEWATCH_GRYPE_SHA256": "bb", "WHALEWATCH_TRIVY_SHA256": "cc",
	}
	read := func(env map[string]string) (Config, error) {
		reader := envconf.New(func(k string) string { return env[k] })
		config := ReadConfig(reader)
		return config, reader.Err()
	}
	got, err := read(digests)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Syft:          Tool{Path: "/usr/local/bin/syft", SHA256: "aa"},
		Grype:         Tool{Path: "/usr/local/bin/grype", SHA256: "bb"},
		Trivy:         Tool{Path: "/usr/local/bin/trivy", SHA256: "cc"},
		CatalogLimits: Limits{Time: 4 * time.Minute, OutputBytes: 512 << 20},
		GrypeLimits:   Limits{Time: 2 * time.Minute, OutputBytes: 256 << 20},
		TrivyLimits:   Limits{Time: 2 * time.Minute, OutputBytes: 256 << 20},
	}
	if got != want {
		t.Errorf("defaults %+v, want %+v", got, want)
	}

	set := map[string]string{
		"WHALEWATCH_SYFT_PATH": "/opt/syft", "WHALEWATCH_GRYPE_PATH": "/opt/grype", "WHALEWATCH_TRIVY_PATH": "/opt/trivy",
		"WHALEWATCH_CATALOG_TIME_LIMIT": "90s", "WHALEWATCH_CATALOG_OUTPUT_LIMIT": "1048576",
		"WHALEWATCH_GRYPE_TIME_LIMIT": "30s", "WHALEWATCH_GRYPE_OUTPUT_LIMIT": "2097152",
		"WHALEWATCH_TRIVY_TIME_LIMIT": "45s", "WHALEWATCH_TRIVY_OUTPUT_LIMIT": "3145728",
	}
	for k, v := range digests {
		set[k] = v
	}
	got, err = read(set)
	if err != nil {
		t.Fatal(err)
	}
	want = Config{
		Syft:          Tool{Path: "/opt/syft", SHA256: "aa"},
		Grype:         Tool{Path: "/opt/grype", SHA256: "bb"},
		Trivy:         Tool{Path: "/opt/trivy", SHA256: "cc"},
		CatalogLimits: Limits{Time: 90 * time.Second, OutputBytes: 1 << 20},
		GrypeLimits:   Limits{Time: 30 * time.Second, OutputBytes: 2 << 20},
		TrivyLimits:   Limits{Time: 45 * time.Second, OutputBytes: 3 << 20},
	}
	if got != want {
		t.Errorf("settings %+v, want %+v", got, want)
	}

	// A digest has no default.
	for name := range digests {
		without := map[string]string{}
		for k, v := range digests {
			if k != name {
				without[k] = v
			}
		}
		if _, err := read(without); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("without %s: %v", name, err)
		}
	}
}
