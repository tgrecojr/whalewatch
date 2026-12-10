package scanning

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// standIn runs the fake tools: shell scripts that copy a prepared document to
// where the real tool would write. A tool's environment holds only HOME and
// TMPDIR, so the scripts take everything from their own directory.
type standIn struct {
	t   *testing.T
	dir string
	log *lockedBuffer
	// prepared is the Trivy document as a test wrote it, and filled is that
	// document naming the layers of the image last scanned.
	prepared, filled []byte
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

const script = `#!/bin/sh
dir='@DIR@'
tool=@TOOL@
case "$1" in version|--version) echo "{\"@FIELD@\": \"@VERSION@\"}"; exit 0 ;; esac
step=run
[ $tool = syft ] && step=$1
previous= out=
for argument in "$@"; do
  case "$previous" in -o) out=${argument#*=} ;; --file) out=$argument ;; esac
  previous=$argument
done
case "$1" in sbom:*) /bin/cp "${1#sbom:}" "$dir/grype.input" ;; esac
[ $step = convert ] && /bin/cp "$2" "$dir/convert.input"
: > "$dir/$tool.$step.started"
[ -f "$dir/$tool.$step.sh" ] && . "$dir/$tool.$step.sh"
echo tool-said-this
/bin/cp "$dir/$tool.$step.json" "$out"
`

const renamedSHA = knownSHA

// documents are what the fake tools find in an image holding openssl and a jar
// that the Java database knows.
func newStandIn(t *testing.T) *standIn {
	t.Helper()
	s := &standIn{t: t, dir: t.TempDir(), log: &lockedBuffer{}}
	openssl := artifact{id: "ssl", typ: "deb", name: "openssl", version: "3.0",
		locations: "[" + location("/var/lib/dpkg/status", "/var/lib/dpkg/status", diff1, "primary") + "]"}
	jar := artifact{id: "jar", typ: "java-archive", name: "guess", version: "0.1",
		locations: "[" + location("/app/lib.jar", "/app/lib.jar", diff1, "primary") + "]",
		metadata:  `{"digest": [{"algorithm": "sha1", "value": "` + renamedSHA + `"}]}`}
	s.write("syft.scan.json", string(syftDocument(`{"id": "debian", "versionID": "12"}`, "", openssl, jar)))
	s.write("syft.convert.json", `{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
		{"bom-ref": "x?package-id=ssl", "name": "openssl"}, {"bom-ref": "y?package-id=jar", "name": "real-lib"}]}`)
	s.write("grype.run.json", string(grypeDocument(matchedAs("debian", "12"),
		`{"vulnerability": {"id": "CVE-2026-0001", "severity": "High"}, "artifact": {"id": "ssl"}}`)))
	s.write("trivy.run.json", string(trivyDocument(`{"Family": "debian", "Name": "12.5"}`)))
	return s
}

func (s *standIn) write(name, content string) {
	s.t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, name), []byte(content), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *standIn) exists(name string) bool {
	_, err := os.Stat(filepath.Join(s.dir, name))
	return err == nil
}

func (s *standIn) config() Config {
	s.t.Helper()
	tool := func(name, field string) Tool {
		content := strings.NewReplacer("@DIR@", s.dir, "@TOOL@", name, "@FIELD@", field,
			"@VERSION@", name+"-9.9").Replace(script)
		path := filepath.Join(s.dir, name)
		if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
			s.t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(content))
		return Tool{Path: path, SHA256: hex.EncodeToString(sum[:])}
	}
	limits := Limits{Time: time.Minute, OutputBytes: 1 << 20}
	return Config{
		Syft: tool("syft", "version"), Grype: tool("grype", "version"), Trivy: tool("trivy", "Version"),
		CatalogLimits: limits, GrypeLimits: limits, TrivyLimits: limits,
		Log:      logging.New(logging.Config{Out: s.log, Service: logging.ServiceWorker}),
		Confiner: unconfined{},
	}
}

var trivyUpdated = time.Date(2026, 12, 7, 1, 2, 3, 0, time.UTC)

// fullSnapshot holds every database a scan reads.
func fullSnapshot(t *testing.T) string {
	t.Helper()
	snapshot := grypeSnapshot(t, 6)
	java, err := os.ReadFile(filepath.Join(javaSnapshot(t), "trivy", "java-db", "trivy-java.db"))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{
		"trivy/db/metadata.json":      []byte(`{"UpdatedAt": "2026-12-07T01:02:03Z"}`),
		"trivy/java-db/metadata.json": []byte(`{"UpdatedAt": "2026-12-07T01:02:03Z"}`),
		"trivy/java-db/trivy-java.db": java,
		"manifest.json": []byte(`{"databases":[
			{"name":"grype","built":"2026-12-08T06:21:43Z"},
			{"name":"trivy","built":"2026-12-07T01:02:03Z"},
			{"name":"trivy-java","built":"2026-12-07T01:02:03Z"}]}`),
	} {
		path := filepath.Join(snapshot, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return snapshot
}

func request(t *testing.T) Request {
	t.Helper()
	return Request{
		ScanID: "123e4567-e89b-12d3-a456-426614174000", CorrelationID: "corr-1", Attempt: 2,
		Layout: imageOf(t, "application/vnd.oci.image.layer.v1.tar+gzip", layer{
			"etc/os-release": "ID=debian\n", "var/lib/dpkg/status": "x", "app/lib.jar": "x",
			"app/skipped.jar": "x",
		}),
		Snapshot: fullSnapshot(t), Scratch: t.TempDir(), StartedAt: scanStart,
	}
}

// sees makes the prepared Trivy document name the layers of the image in r, as
// Trivy does of the image it read.
func (s *standIn) sees(r Request) {
	s.t.Helper()
	path := filepath.Join(s.dir, "trivy.run.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	switch {
	case bytes.Contains(data, []byte(diffIDsOfTheImage)):
		s.prepared = data
	case s.prepared == nil || !bytes.Equal(data, s.filled):
		return // the test wrote a document of its own
	}
	ids := []byte("[]")
	if _, config, err := readImage(r.Layout); err == nil {
		if ids, err = json.Marshal(config.RootFS.DiffIDs); err != nil {
			s.t.Fatal(err)
		}
	}
	s.filled = bytes.ReplaceAll(s.prepared, []byte(diffIDsOfTheImage), ids)
	if err := os.WriteFile(path, s.filled, 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *standIn) scan(ctx context.Context, config Config, r Request) Report {
	s.t.Helper()
	scanner, err := New(config)
	if err != nil {
		s.t.Fatal(err)
	}
	s.sees(r)
	report := scanner.Scan(ctx, r)
	if len(report.Adapters) != 2 || report.Adapters[0].Scanner != "grype" || report.Adapters[1].Scanner != "trivy" {
		s.t.Fatalf("adapters: %+v", report.Adapters)
	}
	return report
}

// stages are the stage.completed events, keyed by stage or scanner name.
func (s *standIn) stages() map[string]map[string]any {
	s.t.Helper()
	s.log.mu.Lock()
	defer s.log.mu.Unlock()
	out := map[string]map[string]any{}
	decoder := json.NewDecoder(bytes.NewReader(s.log.b.Bytes()))
	for {
		var line map[string]any
		if err := decoder.Decode(&line); err == io.EOF {
			return out
		} else if err != nil {
			s.t.Fatal(err)
		}
		if line["event"] != "stage.completed" {
			continue
		}
		name, _ := line["stage"].(string)
		if scanner, ok := line["scanner"].(string); ok {
			name = scanner
		}
		out[name] = line
	}
}

func (s *standIn) logged() string {
	s.log.mu.Lock()
	defer s.log.mu.Unlock()
	return s.log.b.String()
}

// @spec SCAN-ORDER-004, SCAN-CAT-001, SCAN-CAT-002, SCAN-CAT-004, SCAN-COV-006
// @spec SCAN-FIELD-001, SCAN-FIELD-002, SCAN-LOG-001
// @spec RESULT-INPUT-007, RESULT-INPUT-009, RESULT-SUPP-006
func TestSuccessfulScan(t *testing.T) {
	s := newStandIn(t)
	got := s.scan(t.Context(), s.config(), request(t))

	c := got.Cataloger
	if c.Status != result.StatusSucceeded || c.Version != "syft-9.9" {
		t.Errorf("cataloger %s %s", c.Status, c.Version)
	}
	var names []string
	for _, p := range c.Packages {
		names = append(names, p.Name)
	}
	if !slices.Equal(names, []string{"openssl", "org.real:real-lib"}) {
		t.Errorf("packages %q", names)
	}
	wantOS := result.CatalogerOS{Family: "debian", Release: "12", HasReleaseFile: true, HasPackageDB: true, PackageDBReadable: true}
	if c.OS != wantOS {
		t.Errorf("OS %+v", c.OS)
	}
	if len(c.Unread) != 1 || c.Unread[0].Path != "/app/skipped.jar" {
		t.Errorf("unread %+v", c.Unread)
	}
	// Grype and the converter are given the document after identification.
	for _, name := range []string{"grype.input", "convert.input"} {
		data, err := os.ReadFile(filepath.Join(s.dir, name))
		if err != nil || !strings.Contains(string(data), "pkg:maven/org.real/real-lib@5.3.17") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !strings.Contains(string(got.SBOM), `"whalewatch:identity"`) {
		t.Errorf("SBOM %s", got.SBOM)
	}

	grype, trivy := got.Adapters[0], got.Adapters[1]
	if grype.Status != result.StatusSucceeded || grype.Version != "grype-9.9" || !grype.ClaimsCoverage {
		t.Errorf("grype %+v", grype)
	}
	if trivy.Status != result.StatusSucceeded || trivy.Version != "trivy-9.9" || trivy.ClaimsCoverage {
		t.Errorf("trivy %+v", trivy)
	}
	if grype.OS.Support != result.SupportSupported || grype.OS.EOLDate != "2028-06-30" {
		t.Errorf("grype OS %+v", grype.OS)
	}
	// openssl is covered and the jar's ecosystem is too; the finding stands.
	if len(grype.Packages) != 2 || len(grype.Findings) != 1 {
		t.Errorf("grype packages %+v findings %+v", grype.Packages, grype.Findings)
	}
	built := time.Date(2026, 12, 8, 6, 21, 43, 0, time.UTC)
	if len(grype.Databases) != 1 || !grype.Databases[0].BuiltAt.Equal(built) {
		t.Errorf("grype databases %+v", grype.Databases)
	}
	if len(trivy.Databases) != 2 || trivy.Databases[0].Name != "trivy" || trivy.Databases[1].Name != "trivy-java" ||
		!trivy.Databases[0].BuiltAt.Equal(trivyUpdated) || !trivy.Databases[1].BuiltAt.Equal(trivyUpdated) {
		t.Errorf("trivy databases %+v", trivy.Databases)
	}
	if len(got.Failures) != 0 || got.CatalogDuration <= 0 || len(got.ScannerDurations) != 2 {
		t.Errorf("failures %+v, durations %v %v", got.Failures, got.CatalogDuration, got.ScannerDurations)
	}

	stages := s.stages()
	for _, name := range []string{"catalog", "grype", "trivy"} {
		line := stages[name]
		if line == nil || line["status"] != "SUCCEEDED" || line["scan_id"] != "123e4567-e89b-12d3-a456-426614174000" ||
			line["correlation_id"] != "corr-1" || line["attempt"] != float64(2) {
			t.Errorf("%s: %v", name, line)
		}
	}
}

// A package no scanner data covers still keeps the matches reported for it.
//
// @spec SCAN-COV-006
func TestUncoveredPackagesKeepTheirMatches(t *testing.T) {
	s := newStandIn(t)
	s.write("syft.scan.json", string(syftDocument("", "",
		artifact{id: "ssl", typ: "conan", name: "thing", version: "1"})))
	got := s.scan(t.Context(), s.config(), request(t))
	grype := got.Adapters[0]
	if len(grype.Packages) != 1 || grype.Packages[0].Covered || len(grype.Findings) != 1 {
		t.Errorf("packages %+v findings %+v", grype.Packages, grype.Findings)
	}
}

// Nothing from the image or the tools reaches the log.
//
// @spec OBS-SAFE-001, OBS-SAFE-002
func TestLogsNameNothingFromTheImage(t *testing.T) {
	s := newStandIn(t)
	s.scan(t.Context(), s.config(), request(t))
	s.write("syft.scan.sh", "exit 3")
	s.scan(t.Context(), s.config(), request(t))
	for _, forbidden := range []string{"openssl", "real-lib", "skipped.jar", "CVE-2026", "tool-said-this"} {
		if strings.Contains(s.logged(), forbidden) {
			t.Errorf("the log holds %q", forbidden)
		}
	}
}

// The adapters wait for the cataloger, and run beside each other: each stand-in
// scanner finishes only once the other has started.
//
// @spec SCAN-ORDER-001, SCAN-ORDER-002
func TestOrder(t *testing.T) {
	s := newStandIn(t)
	s.write("syft.convert.sh", `/bin/sleep 0.3
[ -f "$dir/grype.run.started" ] && exit 9
[ -f "$dir/trivy.run.started" ] && exit 9
:`)
	for tool, other := range map[string]string{"grype": "trivy", "trivy": "grype"} {
		s.write(tool+".run.sh", `n=0
while [ ! -f "$dir/`+other+`.run.started" ]; do /bin/sleep 0.05; n=$((n+1)); [ $n -gt 100 ] && exit 9; done`)
	}
	got := s.scan(t.Context(), s.config(), request(t))
	if got.Cataloger.Status != result.StatusSucceeded ||
		got.Adapters[0].Status != result.StatusSucceeded || got.Adapters[1].Status != result.StatusSucceeded {
		t.Errorf("%s %+v", got.Cataloger.Status, got.Adapters)
	}
}

// failedCataloging checks what holds whenever cataloging does not succeed.
func failedCataloging(t *testing.T, s *standIn, got Report, status, code string) {
	t.Helper()
	c := got.Cataloger
	if c.Status != result.StatusFailed || len(c.Packages) != 0 || len(c.Unread) != 0 || c.OS != (result.CatalogerOS{}) {
		t.Errorf("cataloger %+v", c)
	}
	if c.Version != "syft-9.9" || got.SBOM != nil {
		t.Errorf("version %q, SBOM %s", c.Version, got.SBOM)
	}
	grype := got.Adapters[0]
	if grype.Status != result.StatusNotRun || grype.Detail == "" || !grype.ClaimsCoverage ||
		grype.Version != "grype-9.9" || len(grype.Databases) != 1 || len(grype.Packages) != 0 || len(grype.Findings) != 0 ||
		grype.OS != (result.AdapterOS{}) {
		t.Errorf("grype %+v", grype)
	}
	if s.exists("grype.run.started") {
		t.Error("Grype was run")
	}
	stages := s.stages()
	if line := stages["catalog"]; line == nil || line["status"] != status || line["error_code"] != code {
		t.Errorf("catalog stage %v, want %s %s", line, status, code)
	}
	if stages["grype"] != nil {
		t.Errorf("a stage that did not run was logged: %v", stages["grype"])
	}
}

// @spec SCAN-ORDER-003, SCAN-CAT-009, SCAN-FIELD-001, SCAN-FIELD-003, SCAN-LOG-002, SCAN-IDX-007
// @spec RESULT-INPUT-007, SCAN-JUDGE-007
func TestCatalogingFailures(t *testing.T) {
	for name, c := range map[string]struct {
		arrange func(*standIn, *Request)
		code    string
		noImage bool
	}{
		"Syft fails":                 {func(s *standIn, _ *Request) { s.write("syft.scan.sh", "exit 3") }, "TOOL_EXIT_NONZERO", false},
		"Syft writes nothing useful": {func(s *standIn, _ *Request) { s.write("syft.scan.json", "{}") }, "TOOL_OUTPUT_INVALID", false},
		"conversion fails":           {func(s *standIn, _ *Request) { s.write("syft.convert.sh", "exit 3") }, "TOOL_EXIT_NONZERO", false},
		"SBOM lacks a renamed component": {func(s *standIn, _ *Request) {
			s.write("syft.convert.json", `{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": []}`)
		}, "TOOL_OUTPUT_INVALID", false},
		"a layer cannot be read": {func(s *standIn, r *Request) {
			r.Layout = imageOf(s.t, "application/vnd.oci.image.layer.v1.tar+brotli", layer{"a": "1"})
		}, "IMAGE_UNREADABLE", false},
		"no image": {func(s *standIn, r *Request) { r.Layout = s.t.TempDir() }, "IMAGE_UNREADABLE", true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStandIn(t)
			r := request(t)
			c.arrange(s, &r)
			got := s.scan(t.Context(), s.config(), r)
			failedCataloging(t, s, got, "FAILED", c.code)
			if c.noImage {
				// Trivy ran, and nothing shows that what it read is the image.
				if trivy := got.Adapters[1]; trivy.Status != result.StatusFailed || !s.exists("trivy.run.started") {
					t.Errorf("trivy %+v", trivy)
				}
				if line := s.stages()["trivy"]; line == nil || line["error_code"] != "IMAGE_UNREADABLE" {
					t.Errorf("trivy stage %v", line)
				}
				return
			}
			if got.Adapters[1].Status != result.StatusSucceeded {
				t.Errorf("trivy did not run on: %+v", got.Adapters[1])
			}
			// Trivy found an OS, and cannot say the image has none.
			if got.Adapters[1].OS.Support != result.SupportUnknown {
				t.Errorf("trivy OS %+v", got.Adapters[1].OS)
			}
			if len(got.Failures) != 0 {
				t.Errorf("failures %+v", got.Failures)
			}
		})
	}
}

// @spec SCAN-FIELD-007
func TestNoOSClaimWithoutACatalog(t *testing.T) {
	s := newStandIn(t)
	s.write("syft.scan.sh", "exit 3")
	s.write("trivy.run.json", string(trivyDocument("")))
	got := s.scan(t.Context(), s.config(), request(t))
	if got.Adapters[1].OS.Support != result.SupportUnknown {
		t.Errorf("trivy OS %+v", got.Adapters[1].OS)
	}
}

// @spec SCAN-CAT-005, SCAN-LOG-003, SCAN-LOG-002
func TestCatalogerOutOfItsOwnTime(t *testing.T) {
	for _, step := range []string{"syft.scan.sh", "syft.convert.sh"} {
		s := newStandIn(t)
		s.write(step, "/bin/sleep 30")
		config := s.config()
		config.CatalogLimits.Time = time.Second
		got := s.scan(t.Context(), config, request(t))
		failedCataloging(t, s, got, "TIMED_OUT", "TOOL_TIMEOUT")
		if len(got.Failures) != 0 || got.Adapters[1].Status != result.StatusSucceeded {
			t.Errorf("%s: failures %+v, trivy %s", step, got.Failures, got.Adapters[1].Status)
		}
	}
}

// @spec SCAN-CAT-006, SCAN-JUDGE-002
func TestScanDeadline(t *testing.T) {
	for name, deadline := range map[string]time.Duration{"stops the cataloger": time.Second, "has passed": -time.Second} {
		t.Run(name, func(t *testing.T) {
			s := newStandIn(t)
			s.write("syft.scan.sh", "/bin/sleep 30")
			config := s.config()
			ctx, cancel := context.WithTimeout(t.Context(), deadline)
			defer cancel()
			scanner, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			r := request(t)
			s.sees(r)
			got := scanner.Scan(ctx, r)
			if got.Cataloger.Status != result.StatusFailed {
				t.Errorf("cataloger %s", got.Cataloger.Status)
			}
			if len(got.Failures) != 1 || got.Failures[0].Code != result.GapScanTimeout {
				t.Errorf("failures %+v", got.Failures)
			}
			if len(got.Adapters) != 2 {
				t.Fatalf("adapters %+v", got.Adapters)
			}
			if trivy := got.Adapters[1]; trivy.Status != result.StatusTimedOut || trivy.Timeout != result.TimeoutScan {
				t.Errorf("trivy %+v", trivy)
			}
		})
	}
}

// @spec SCAN-JUDGE-002, SCAN-JUDGE-003, SCAN-JUDGE-004, SCAN-FIELD-001, SCAN-FIELD-002
// @spec SCAN-FIELD-003, SCAN-GRYPE-004, SCAN-LOG-002, SCAN-LOG-003
// @spec RESULT-INPUT-007
func TestAdapterFailures(t *testing.T) {
	for name, c := range map[string]struct {
		adapter      int
		arrange      func(*standIn, *Request, *Config)
		status       result.Status
		code, logged string
	}{
		"Grype fails": {0, func(s *standIn, _ *Request, _ *Config) { s.write("grype.run.sh", "exit 3") },
			result.StatusFailed, "TOOL_EXIT_NONZERO", "FAILED"},
		"Grype is killed": {0, func(s *standIn, _ *Request, _ *Config) { s.write("grype.run.sh", "kill -9 $$") },
			result.StatusFailed, "TOOL_KILLED", "FAILED"},
		"Grype names an unlisted package": {0, func(s *standIn, _ *Request, _ *Config) {
			s.write("grype.run.json", string(grypeDocument(matchedAs("debian", "12"),
				`{"vulnerability": {"id": "CVE-1"}, "artifact": {"id": "none"}}`)))
		}, result.StatusFailed, "TOOL_OUTPUT_INVALID", "FAILED"},
		"unknown database schema": {0, func(s *standIn, r *Request, _ *Config) {
			java := r.Snapshot
			r.Snapshot = grypeSnapshot(s.t, 7)
			if err := os.Rename(filepath.Join(java, "trivy"), filepath.Join(r.Snapshot, "trivy")); err != nil {
				s.t.Fatal(err)
			}
		}, result.StatusFailed, "DATABASE_UNREADABLE", "FAILED"},
		"Trivy takes too long": {1, func(s *standIn, _ *Request, config *Config) {
			s.write("trivy.run.sh", "/bin/sleep 30")
			config.TrivyLimits.Time = 500 * time.Millisecond
		}, result.StatusTimedOut, "TOOL_TIMEOUT", "TIMED_OUT"},
		"Trivy writes too much": {1, func(_ *standIn, _ *Request, config *Config) {
			config.TrivyLimits.OutputBytes = 10
		}, result.StatusFailed, "TOOL_OUTPUT_TOO_LARGE", "FAILED"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStandIn(t)
			r, config := request(t), s.config()
			c.arrange(s, &r, &config)
			got := s.scan(t.Context(), config, r)
			a := got.Adapters[c.adapter]
			if a.Status != c.status || a.Detail == "" || strings.Contains(a.Detail, "tool-said-this") {
				t.Errorf("%+v", a)
			}
			if a.Status == result.StatusTimedOut && a.Timeout != result.TimeoutAdapter {
				t.Errorf("scope %q", a.Timeout)
			}
			if a.Version == "" || len(a.Databases) != 1+c.adapter || a.ClaimsCoverage != (c.adapter == 0) {
				t.Errorf("fields %+v", a)
			}
			if a.OS != (result.AdapterOS{}) || len(a.Packages) != 0 || len(a.Findings) != 0 {
				t.Errorf("a failed report carries results: %+v", a)
			}
			if other := got.Adapters[1-c.adapter]; other.Status != result.StatusSucceeded {
				t.Errorf("the other adapter: %+v", other)
			}
			line := s.stages()[a.Scanner]
			if line == nil || line["status"] != c.logged || line["error_code"] != c.code {
				t.Errorf("stage %v, want %s %s", line, c.logged, c.code)
			}
		})
	}
}

// @spec SCAN-JAVA-005
func TestUnreadableJavaDatabaseIsLogged(t *testing.T) {
	s := newStandIn(t)
	r := request(t)
	if err := os.WriteFile(filepath.Join(r.Snapshot, "trivy", "java-db", "trivy-java.db"),
		[]byte(strings.Repeat("not a database ", 10)), 0o600); err != nil {
		t.Fatal(err)
	}
	got := s.scan(t.Context(), s.config(), r)
	if got.Cataloger.Status != result.StatusSucceeded || got.Cataloger.Packages[1].Name == "org.real:real-lib" {
		t.Errorf("cataloger %+v", got.Cataloger)
	}
	if !strings.Contains(s.logged(), `"event":"error.internal"`) || !strings.Contains(s.logged(), "DATABASE_UNREADABLE") {
		t.Errorf("log %s", s.logged())
	}
}

// A build time the manifest does not give is stated as unknown, not hidden.
//
// @spec SCAN-FIELD-002
func TestUnknownDatabaseAges(t *testing.T) {
	s := newStandIn(t)
	r := request(t)
	manifest := `{"databases":[{"name":"trivy-java","built":"2026-12-07T01:02:03Z"}]}`
	if err := os.WriteFile(filepath.Join(r.Snapshot, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	trivy := s.scan(t.Context(), s.config(), r).Adapters[1]
	if len(trivy.Databases) != 2 || !trivy.Databases[0].BuiltAt.IsZero() || trivy.Databases[1].BuiltAt.IsZero() {
		t.Errorf("databases %+v", trivy.Databases)
	}
}

// One scanner serves many scans at once.
//
// @spec SCAN-RUN-004
func TestScansAtTheSameTime(t *testing.T) {
	s := newStandIn(t)
	scanner, err := New(s.config())
	if err != nil {
		t.Fatal(err)
	}
	requests := []Request{request(t), request(t), request(t), request(t)}
	s.sees(requests[0])
	reports := make([]Report, len(requests))
	var wait sync.WaitGroup
	for i, r := range requests {
		wait.Go(func() { reports[i] = scanner.Scan(t.Context(), r) })
	}
	wait.Wait()
	for _, got := range reports {
		if got.Cataloger.Status != result.StatusSucceeded || len(got.Adapters) != 2 {
			t.Errorf("%+v", got.Cataloger)
		}
	}
}
