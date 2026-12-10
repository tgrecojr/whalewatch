package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/confine"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/s3store/s3test"
	"github.com/tgrecojr/whalewatch/internal/scanning"
	"github.com/tgrecojr/whalewatch/internal/snapshot/snapshottest"
	"github.com/tgrecojr/whalewatch/internal/testdb"
)

// The test binary is the launcher of the tools it confines, as the worker is.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == confine.Flag {
		os.Exit(confine.Main(os.Args[2:]))
	}
	os.Exit(m.Run())
}

// rig is a complete, valid environment for a worker: a job store, a store for
// SBOMs, a registry, stand-in tools, a snapshot directory, and a scratch directory.
type rig struct {
	env      map[string]string
	store    *jobs.Store
	image    image
	record   string // where the stand-in tools write
	confiner scanning.Confiner
	snapshot string
	scratch  string
	world    *snapshottest.World
	node     *snapshottest.Node
}

const stubTool = `#!/bin/sh
# A stand-in tool: it states its version, and fails any scan after recording what
# it was given. While %[1]s/hold exists it waits.
case "$1" in
  version|--version) echo '{"version":"%[2]s"}'; exit 0 ;;
esac
/usr/bin/env > %[1]s/env-$$
touch %[1]s/started
while [ -e %[1]s/hold ]; do /bin/sleep 0.05; done
echo "SECRET-TOOL-OUTPUT"
exit 1
`

// unconfined runs the stand-in tools as they are: they are shell scripts, and
// the kernel confines a tool to its own binary. Tools are confined for real in
// internal/confine's tests.
type unconfined struct{ err error }

func (c unconfined) Check() error { return c.err }

func (c unconfined) Wrap(path string, args []string, _ scanning.Confinement) (string, []string, error) {
	return path, args, c.err
}

func tool(t *testing.T, dir, name, version, record string) (path, sum string) {
	t.Helper()
	body := []byte(fmt.Sprintf(stubTool, record, version))
	path = filepath.Join(dir, name)
	if err := os.WriteFile(path, body, 0o700); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(body)
	return path, hex.EncodeToString(h[:])
}

// newRig makes the environment. The snapshot is published, and synced to the node's
// directory only when the test calls sync.
func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{record: t.TempDir(), image: newImage(t), scratch: t.TempDir(), confiner: unconfined{}}
	bin := t.TempDir()
	reg := filepath.Join(t.TempDir(), "registries.json")
	if err := os.WriteFile(reg, []byte(`{"registries":[{"host":"`+registryHost+`","kind":"anonymous"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.world = snapshottest.NewWorld(t)
	r.world.Publish()
	r.snapshot = filepath.Join(t.TempDir(), "snapshots")
	r.node = r.world.NewNode(snapshottest.NodeOptions{Dir: r.snapshot})
	r.env = map[string]string{
		"WHALEWATCH_DATABASE_URL":     testdb.New(t),
		"WHALEWATCH_REGISTRY_CONFIG":  reg,
		"WHALEWATCH_SBOM_STORE":       "s3://" + s3test.Bucket(t) + "/sboms",
		"WHALEWATCH_S3_ENDPOINT":      s3test.Endpoint(t),
		"WHALEWATCH_SNAPSHOT_DIR":     r.snapshot,
		"WHALEWATCH_SCRATCH_DIR":      r.scratch,
		"WHALEWATCH_SCRATCH_MIN_FREE": "1MiB",
		"WHALEWATCH_HEALTH_LISTEN":    "127.0.0.1:0",
		"WHALEWATCH_NODE_NAME":        "node-1",
		"WHALEWATCH_POLL_INTERVAL":    "50ms",
	}
	for _, c := range []struct{ name, version string }{{"SYFT", "1.57.2"}, {"GRYPE", "0.122.1"}, {"TRIVY", "0.77.0"}} {
		path, sum := tool(t, bin, strings.ToLower(c.name), c.version, r.record)
		r.env["WHALEWATCH_"+c.name+"_PATH"] = path
		r.env["WHALEWATCH_"+c.name+"_SHA256"] = sum
	}
	store, err := jobs.Open(context.Background(), r.env["WHALEWATCH_DATABASE_URL"], jobs.DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	r.store = store
	return r
}

// sync makes the published snapshot current on the node.
func (r *rig) sync(t *testing.T) {
	t.Helper()
	if err := r.node.Syncer.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.node.Syncer.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.node.Current() == "" {
		t.Fatal("the node has no current snapshot")
	}
}

func (r *rig) submit(t *testing.T) string {
	t.Helper()
	sub, err := r.store.Submit(context.Background(), r.image.target, jobs.Requester{CorrelationID: "c-1", CorrelationSource: "GENERATED", Caller: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	return sub.ScanID
}

func (r *rig) state(t *testing.T, scanID string) jobs.State {
	t.Helper()
	job, err := r.store.Get(context.Background(), scanID)
	if err != nil {
		t.Fatal(err)
	}
	return job.State
}

func (r *rig) waitState(t *testing.T, scanID string, want jobs.State) {
	t.Helper()
	for range 600 {
		if r.state(t, scanID) == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the job is %s, want %s", r.state(t, scanID), want)
}

func (r *rig) hold(t *testing.T, on bool) {
	t.Helper()
	path := filepath.Join(r.record, "hold")
	if on {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) waitStarted(t *testing.T) {
	t.Helper()
	for range 600 {
		if _, err := os.Stat(filepath.Join(r.record, "started")); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no tool started")
}

func (r *rig) attempts(t *testing.T) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(r.scratch, "attempt-*"))
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

// running is a worker process in a goroutine.
type running struct {
	cancel context.CancelFunc
	done   chan struct{}
	code   int
	log    *snapshottest.Log
	addr   chan string
}

func (r *rig) start(t *testing.T, env map[string]string) *running {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	p := &running{cancel: cancel, done: make(chan struct{}), log: &snapshottest.Log{}, addr: make(chan string, 1)}
	h := testHooks{
		Transport: r.image.transport, NotReadyWait: 100 * time.Millisecond,
		Listening: func(addr string) { p.addr <- addr },
		Confiner:  r.confiner,
	}
	go func() { p.code = runWith(ctx, get(env), p.log, h); close(p.done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-p.done:
		case <-time.After(30 * time.Second):
		}
	})
	return p
}

func get(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func (p *running) exits(t *testing.T) int {
	t.Helper()
	select {
	case <-p.done:
		return p.code
	case <-time.After(30 * time.Second):
		t.Fatal("the process did not end")
		return -1
	}
}

func (p *running) stop(t *testing.T) int {
	t.Helper()
	p.cancel()
	return p.exits(t)
}

func (p *running) probe(t *testing.T, path string) int {
	t.Helper()
	var addr string
	select {
	case addr = <-p.addr:
		p.addr <- addr
	case <-time.After(10 * time.Second):
		t.Fatal("the process never listened")
	}
	res, err := http.Get("http://" + addr + path) //nolint:noctx // a test request to a local listener
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, res.Body) //nolint:errcheck // drained
	return res.StatusCode
}

func (p *running) waitProbe(t *testing.T, path string, want int) {
	t.Helper()
	for range 400 {
		if p.probe(t, path) == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s answers %d, want %d", path, p.probe(t, path), want)
}

// A job is claimed, its image pulled, scanned by tools that fail, and delivered;
// nothing is left in scratch; a stop ends the process well.
// @spec JOB-PROC-004, JOB-PROC-005, JOB-PROC-006, JOB-PROC-007, JOB-PROC-011
func TestAJobIsPulledScannedAndDelivered(t *testing.T) {
	r := newRig(t)
	r.sync(t)
	p := r.start(t, r.env)
	p.waitProbe(t, "/readyz", 200)
	scanID := r.submit(t)
	r.waitState(t, scanID, jobs.Done)
	// The job is done before the worker has logged the end of the attempt and removed
	// its scratch directory, so the process is stopped, which waits for the attempt,
	// before either is looked at.
	if code := p.stop(t); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	if len(p.log.Named(t, "scan.completed")) == 0 {
		t.Errorf("no scan.completed in: %s", p.log.Text())
	}
	if got := r.attempts(t); len(got) != 0 {
		t.Errorf("scratch holds %v", got)
	}
	if strings.Contains(p.log.Text(), "SECRET-TOOL-OUTPUT") {
		t.Error("a tool's output was logged")
	}
}

// The tools fail, and the job still ends with a result whose scan_id is the
// job's, and every log line that names a scan names that one. Nothing a tool or
// the settings hold reaches the log.
//
// @spec OBS-CORR-010, OBS-SAFE-001, OBS-SAFE-002, RESULT-OUT-005
func TestAScanIsNamedByTheJobIDInItsLogAndItsResult(t *testing.T) {
	r := newRig(t)
	r.sync(t)
	p := r.start(t, r.env)
	p.waitProbe(t, "/readyz", 200)
	scanID := r.submit(t)
	r.waitState(t, scanID, jobs.Done)
	p.stop(t) // the attempt's last log lines come after the job is done

	job, err := r.store.Get(context.Background(), scanID)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		ScanID       string `json:"scan_id"`
		Completeness struct {
			Gaps []any `json:"gaps"`
		} `json:"completeness"`
	}
	if err := json.Unmarshal(job.Result, &doc); err != nil {
		t.Fatalf("the result is not a document: %v", err)
	}
	if doc.ScanID != scanID {
		t.Errorf("the result's scan_id is %q, want the job's %q", doc.ScanID, scanID)
	}
	if len(doc.Completeness.Gaps) == 0 {
		t.Error("the result says nothing of why the image could not be scanned")
	}
	seen := 0
	for _, e := range p.log.Events(t) {
		if got, ok := e["scan_id"]; ok {
			seen++
			if got != scanID {
				t.Errorf("%v names scan %v, want %s", e["event"], got, scanID)
			}
		}
	}
	if seen == 0 {
		t.Error("no log line names the scan")
	}
	for _, secret := range []string{r.env["WHALEWATCH_DATABASE_URL"], "SECRET-TOOL-OUTPUT", "Bearer ", "X-Amz-Signature"} {
		if secret != "" && strings.Contains(p.log.Text(), secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}

// A worker that cannot confine its tools is alive and never ready, says why, and
// claims nothing, although its snapshot is current.
//
// @spec SCAN-CONF-005, JOB-PROC-005
func TestAWorkerThatCannotConfineItsToolsIsNotReady(t *testing.T) {
	r := newRig(t)
	r.confiner = unconfined{err: fmt.Errorf("%w: not built for Linux", scanning.ErrConfinementUnavailable)}
	r.sync(t)
	scanID := r.submit(t)
	p := r.start(t, r.env)
	p.waitProbe(t, "/healthz", 200)
	p.waitProbe(t, "/readyz", 503)
	for range 200 {
		if len(p.log.Named(t, "worker.not_ready")) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	events := p.log.Named(t, "worker.not_ready")
	if len(events) == 0 {
		t.Fatalf("no worker.not_ready in: %s", p.log.Text())
	}
	if events[0]["reason_code"] != "CONFINEMENT_UNAVAILABLE" {
		t.Errorf("event %v", events[0])
	}
	time.Sleep(400 * time.Millisecond)
	if got := r.state(t, scanID); got != jobs.Queued {
		t.Errorf("the job is %s while its tools cannot be confined", got)
	}
	if _, err := os.Stat(filepath.Join(r.record, "started")); err == nil {
		t.Error("a tool ran unconfined")
	}
	if p.probe(t, "/readyz") != 503 {
		t.Error("the worker became ready")
	}
	p.stop(t)
}

// A worker whose node has no snapshot is alive and not ready, claims nothing, and
// becomes ready when the snapshot is current.
// @spec JOB-PROC-005, JOB-PROC-006, JOB-PROC-011, DIST-OBS-005
func TestAWorkerIsNotReadyUntilASnapshotIsCurrent(t *testing.T) {
	r := newRig(t)
	scanID := r.submit(t)
	p := r.start(t, r.env)
	p.waitProbe(t, "/healthz", 200)
	p.waitProbe(t, "/readyz", 503)
	// The probes answer before the worker has started its loop, so wait for it to say why it is not ready.
	for range 200 {
		if len(p.log.Named(t, "worker.not_ready")) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(p.log.Named(t, "worker.not_ready")) == 0 {
		t.Errorf("no worker.not_ready in: %s", p.log.Text())
	}
	time.Sleep(400 * time.Millisecond)
	if got := r.state(t, scanID); got != jobs.Queued {
		t.Fatalf("the job is %s while the worker is not ready", got)
	}
	r.sync(t)
	p.waitProbe(t, "/readyz", 200)
	r.waitState(t, scanID, jobs.Done)
	p.stop(t)
}

// Not enough free space is not ready.
// @spec JOB-PROC-005, JOB-PROC-011
func TestAWorkerWithTooLittleScratchSpaceIsNotReady(t *testing.T) {
	r := newRig(t)
	r.sync(t)
	r.env["WHALEWATCH_SCRATCH_MIN_FREE"] = "1000000TiB"
	p := r.start(t, r.env)
	p.waitProbe(t, "/healthz", 200)
	p.waitProbe(t, "/readyz", 503)
	p.stop(t)
}

// While an attempt runs the worker stays ready, whatever the snapshot directory
// does; when it ends, the check runs again.
// @spec JOB-PROC-006, JOB-PROC-011
func TestAWorkerStaysReadyWhileItScans(t *testing.T) {
	r := newRig(t)
	r.sync(t)
	r.hold(t, true)
	p := r.start(t, r.env)
	scanID := r.submit(t)
	r.waitStarted(t)
	id := r.node.Current()
	if err := os.Remove(filepath.Join(r.snapshot, "current")); err != nil {
		t.Fatal(err)
	}
	if got := p.probe(t, "/readyz"); got != 200 {
		t.Errorf("/readyz answers %d during an attempt, want 200", got)
	}
	if err := os.Symlink(id, filepath.Join(r.snapshot, "current")); err != nil { // so the worker was not at fault
		t.Fatal(err)
	}
	r.hold(t, false)
	r.waitState(t, scanID, jobs.Done)
	p.waitProbe(t, "/readyz", 200)
	if err := os.Remove(filepath.Join(r.snapshot, "current")); err != nil {
		t.Fatal(err)
	}
	p.waitProbe(t, "/readyz", 503) // idle again: the check runs
	p.stop(t)
}

// A stop during an attempt lets it finish, keeps the probes answering as not
// ready, and exits 0.
// @spec JOB-PROC-006, JOB-PROC-007, JOB-PROC-011
func TestAStopDuringAnAttemptLetsItFinish(t *testing.T) {
	r := newRig(t)
	r.sync(t)
	r.hold(t, true)
	p := r.start(t, r.env)
	scanID := r.submit(t)
	r.waitStarted(t)
	// @spec OBS-DATA-008
	if started := p.log.Named(t, "service.started"); len(started) != 1 || started[0]["service"] != "worker" {
		t.Errorf("service.started %v, want one from the worker", started)
	}
	p.cancel()
	select {
	case <-p.done:
		t.Fatal("the process ended in the middle of an attempt")
	case <-time.After(500 * time.Millisecond):
	}
	// The stop is logged when it begins, not when the attempt has ended.
	if stopping := p.log.Named(t, "service.stopping"); len(stopping) != 1 || stopping[0]["reason_code"] != "SHUTDOWN" {
		t.Errorf("service.stopping %v while an attempt finishes, want one for SHUTDOWN", stopping)
	}
	if got := p.probe(t, "/healthz"); got != 200 {
		t.Errorf("/healthz answers %d while stopping, want 200", got)
	}
	if got := p.probe(t, "/readyz"); got != 503 {
		t.Errorf("/readyz answers %d while stopping, want 503", got)
	}
	r.hold(t, false)
	if code := p.exits(t); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	if got := r.state(t, scanID); got != jobs.Done {
		t.Errorf("the job is %s, want it finished", got)
	}
	if got := r.attempts(t); len(got) != 0 {
		t.Errorf("scratch holds %v", got)
	}
}

// A scanner sees none of the worker's variables.
// @spec JOB-PROC-009, DIST-SEC-004, JOB-PROC-011
func TestAScannerSeesNoneOfTheWorkersVariables(t *testing.T) {
	r := newRig(t)
	r.sync(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIA-hunter2")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "hunter2-secret")
	t.Setenv("WHALEWATCH_TEST_SECRET", "hunter2")
	p := r.start(t, r.env)
	r.waitState(t, r.submit(t), jobs.Done)
	p.stop(t)
	files, err := filepath.Glob(filepath.Join(r.record, "env-*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no tool recorded its environment: %v", err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "hunter2") || strings.Contains(string(data), "AWS_") || strings.Contains(string(data), "WHALEWATCH_") {
			t.Errorf("a tool's environment holds the worker's: %s", data)
		}
	}
}

// A worker that died left its attempts behind; the next start removes them, and
// only them.
// @spec JOB-PROC-003, JOB-PROC-011
func TestAStartAfterAWorkerThatDiedRemovesItsAttempts(t *testing.T) {
	r := newRig(t)
	r.sync(t)
	left := filepath.Join(r.scratch, "attempt-abc123")
	if err := os.MkdirAll(filepath.Join(left, "image"), 0o700); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(r.scratch, "other")
	if err := os.WriteFile(keep, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p := r.start(t, r.env)
	p.waitProbe(t, "/readyz", 200)
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Errorf("the attempt a dead worker left remains: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("a file that is not an attempt was removed: %v", err)
	}
	p.stop(t)
}

// Only one worker uses a scratch directory, and a second removes nothing of the
// first's.
// @spec JOB-PROC-012, JOB-PROC-003, JOB-PROC-011
func TestASecondWorkerOnTheSameScratchDirectoryIsRefused(t *testing.T) {
	r := newRig(t)
	r.sync(t)
	first := r.start(t, r.env)
	first.waitProbe(t, "/readyz", 200)
	live := filepath.Join(r.scratch, "attempt-live")
	if err := os.MkdirAll(live, 0o700); err != nil {
		t.Fatal(err)
	}
	second := r.start(t, r.env)
	if code := second.exits(t); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	refused := second.log.Named(t, "service.refused")
	if len(refused) != 1 || refused[0]["settings"] != "WHALEWATCH_SCRATCH_DIR" {
		t.Errorf("service.refused %v", refused)
	}
	if _, err := os.Stat(live); err != nil {
		t.Errorf("a live attempt's directory was removed: %v", err)
	}
	if code := first.stop(t); code != 0 {
		t.Errorf("the first process exited %d", code)
	}
}

// @spec JOB-PROC-012, JOB-PROC-011
func TestALockHeldByAnotherProcessRefusesTheStart(t *testing.T) {
	r := newRig(t)
	f, err := os.OpenFile(filepath.Join(r.scratch, ".worker.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	p := r.start(t, r.env)
	if code := p.exits(t); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	refused := p.log.Named(t, "service.refused")
	if len(refused) != 1 || refused[0]["settings"] != "WHALEWATCH_SCRATCH_DIR" {
		t.Errorf("service.refused %v", refused)
	}
}

// Each setting that is missing or unusable is named, with no value written.
// @spec JOB-PROC-001, SCAN-CFG-002, JOB-PROC-011
func TestAProcessWithSettingsThatAreMissingOrUnusableNamesThemAndWritesNoValue(t *testing.T) {
	for name, c := range map[string]struct{ set, value, want string }{
		"no job store":                    {"WHALEWATCH_DATABASE_URL", "", "WHALEWATCH_DATABASE_URL"},
		"no registry configuration":       {"WHALEWATCH_REGISTRY_CONFIG", "", "WHALEWATCH_REGISTRY_CONFIG"},
		"a registry configuration absent": {"WHALEWATCH_REGISTRY_CONFIG", "/no/such/hunter2.json", "WHALEWATCH_REGISTRY_CONFIG"},
		"no SBOM store":                   {"WHALEWATCH_SBOM_STORE", "", "WHALEWATCH_SBOM_STORE"},
		"an SBOM store that is not s3":    {"WHALEWATCH_SBOM_STORE", "http://user:hunter2@bucket/x", "WHALEWATCH_SBOM_STORE"},
		"an endpoint without TLS":         {"WHALEWATCH_S3_ENDPOINT", "http://user:hunter2@s3.example.com", "WHALEWATCH_S3_ENDPOINT"},
		"no Syft digest":                  {"WHALEWATCH_SYFT_SHA256", "", "WHALEWATCH_SYFT_SHA256"},
		"a time limit that is not one":    {"WHALEWATCH_GRYPE_TIME_LIMIT", "hunter2", "WHALEWATCH_GRYPE_TIME_LIMIT"},
		"an output limit that is not one": {"WHALEWATCH_TRIVY_OUTPUT_LIMIT", "hunter2", "WHALEWATCH_TRIVY_OUTPUT_LIMIT"},
		"a lease that is not a duration":  {"WHALEWATCH_LEASE", "hunter2", "WHALEWATCH_LEASE"},
		"a database age that is not one":  {"WHALEWATCH_DATABASE_MAX_AGE", "hunter2", "WHALEWATCH_DATABASE_MAX_AGE"},
		"a minimum of space that is not":  {"WHALEWATCH_SCRATCH_MIN_FREE", "hunter2", "WHALEWATCH_SCRATCH_MIN_FREE"},
		"a probe address that is not":     {"WHALEWATCH_HEALTH_LISTEN", "hunter2", "WHALEWATCH_HEALTH_LISTEN"},
		"a node name with a space":        {"WHALEWATCH_NODE_NAME", "hunter2 node", "WHALEWATCH_NODE_NAME"},
		// @spec API-CFG-005
		"an SBOM store still the placeholder": {"WHALEWATCH_SBOM_STORE", "s3://REPLACE_ME/hunter2", "WHALEWATCH_SBOM_STORE"},
		"an endpoint still the placeholder":   {"WHALEWATCH_S3_ENDPOINT", "https://REPLACE_ME.hunter2", "WHALEWATCH_S3_ENDPOINT"},
		"a node name still the placeholder":   {"WHALEWATCH_NODE_NAME", "REPLACE_ME", "WHALEWATCH_NODE_NAME"},
		"a digest still the placeholder":      {"WHALEWATCH_TRIVY_SHA256", "REPLACE_ME", "WHALEWATCH_TRIVY_SHA256"},
		"a job store still the placeholder":   {"WHALEWATCH_DATABASE_URL", "postgres://u:REPLACE_ME@hunter2/db", "WHALEWATCH_DATABASE_URL"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.env[c.set] = c.value
			p := r.start(t, r.env)
			if code := p.exits(t); code != 1 {
				t.Errorf("exit code %d, want 1", code)
			}
			refused := p.log.Named(t, "service.refused")
			if len(refused) != 1 || refused[0]["settings"] != c.want {
				t.Errorf("service.refused %v, want it to name %s", refused, c.want)
			}
			if strings.Contains(p.log.Text(), "hunter2") || strings.Contains(p.log.Text(), "REPLACE_ME") {
				t.Errorf("a value was logged: %s", p.log.Text())
			}
			// @spec OBS-DATA-008
			if n := len(p.log.Named(t, "service.started")) + len(p.log.Named(t, "service.stopping")); n != 0 {
				t.Errorf("a process that refused its settings logged a start or a stop: %s", p.log.Text())
			}
		})
	}
}

// Every setting at fault is named together.
// @spec JOB-PROC-001, JOB-PROC-011
func TestAProcessNamesEverySettingAtFault(t *testing.T) {
	log := &snapshottest.Log{}
	if code := run(context.Background(), func(string) string { return "" }, log); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	refused := log.Named(t, "service.refused")
	if len(refused) != 1 {
		t.Fatalf("%d service.refused lines", len(refused))
	}
	for _, name := range []string{
		"WHALEWATCH_DATABASE_URL", "WHALEWATCH_REGISTRY_CONFIG", "WHALEWATCH_SBOM_STORE",
		"WHALEWATCH_SYFT_SHA256", "WHALEWATCH_GRYPE_SHA256", "WHALEWATCH_TRIVY_SHA256",
	} {
		if !strings.Contains(refused[0]["settings"].(string), name) {
			t.Errorf("settings %v does not name %s", refused[0]["settings"], name)
		}
	}
}

// A tool that is not the one named is refused, naming its path and digest settings.
// @spec JOB-PROC-002, SCAN-RUN-011, JOB-PROC-011
func TestAToolThatFailsVerificationIsNamed(t *testing.T) {
	r := newRig(t)
	r.env["WHALEWATCH_TRIVY_SHA256"] = strings.Repeat("0", 64)
	p := r.start(t, r.env)
	if code := p.exits(t); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	refused := p.log.Named(t, "service.refused")
	if len(refused) != 1 || refused[0]["settings"] != "WHALEWATCH_TRIVY_PATH,WHALEWATCH_TRIVY_SHA256" {
		t.Errorf("service.refused %v", refused)
	}
}

// A scratch directory that cannot be used is refused.
// @spec JOB-PROC-003, JOB-PROC-011
func TestAScratchDirectoryThatCannotBeWrittenIsRefused(t *testing.T) {
	r := newRig(t)
	file := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r.env["WHALEWATCH_SCRATCH_DIR"] = filepath.Join(file, "scratch")
	p := r.start(t, r.env)
	if code := p.exits(t); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	refused := p.log.Named(t, "service.refused")
	if len(refused) != 1 || refused[0]["settings"] != "WHALEWATCH_SCRATCH_DIR" {
		t.Errorf("service.refused %v", refused)
	}
}

// A job store that cannot be reached means no start and no claim.
// @spec JOB-PROC-002, JOB-PROC-011, OBS-DATA-009
func TestAProcessThatCannotOpenTheJobStoreExitsOne(t *testing.T) {
	r := newRig(t)
	r.env["WHALEWATCH_DATABASE_URL"] = "postgres://nobody@127.0.0.1:1/none?connect_timeout=1"
	p := r.start(t, r.env)
	if code := p.exits(t); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	if len(p.log.Named(t, "error.internal")) == 0 || len(p.log.Named(t, "service.refused")) == 0 {
		t.Errorf("the failure is not logged: %s", p.log.Text())
	}
	if strings.Contains(p.log.Text(), "nobody") {
		t.Error("the connection string is in the log")
	}
}

// The probes answer before the tools are verified.
// @spec JOB-PROC-006, JOB-PROC-011
func TestTheProbesAnswerFromTheFirstMoment(t *testing.T) {
	r := newRig(t)
	r.sync(t)
	p := r.start(t, r.env)
	// The listener is announced before the worker runs, and until it runs it is not ready.
	if got := p.probe(t, "/healthz"); got != 200 {
		t.Errorf("/healthz answers %d", got)
	}
	p.stop(t)
}

// The node's name is the host name when none is set.
// @spec JOB-PROC-001, JOB-PROC-010, JOB-PROC-011
func TestTheNodeIsNamedByTheHostNameWhenNoneIsSet(t *testing.T) {
	host, err := os.Hostname()
	if err != nil || host == "" {
		t.Skip("no host name")
	}
	r := newRig(t)
	r.sync(t)
	delete(r.env, "WHALEWATCH_NODE_NAME")
	p := r.start(t, r.env)
	r.waitState(t, r.submit(t), jobs.Done)
	started := p.log.Named(t, "scan.started")
	if len(started) == 0 || started[0]["node"] != host {
		t.Errorf("scan.started %v, want node %q", started, host)
	}
	p.stop(t)
}
