package worker_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
	"github.com/tgrecojr/whalewatch/internal/scanning"
	"github.com/tgrecojr/whalewatch/internal/worker"
)

// newDatabase creates an empty database for one test and returns its URL. A test
// that needs a database fails without one, so that none can pass unrun.
func newDatabase(t *testing.T) string {
	t.Helper()
	server := os.Getenv("WHALEWATCH_TEST_DATABASE_URL")
	if server == "" {
		t.Fatal("no database: run scripts/with-postgres.sh go test ./...")
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	name := "test_" + hex.EncodeToString(suffix)
	admin := connect(t, server)
	if _, err := admin.Exec(context.Background(), "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	})
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

func connect(t *testing.T, url string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

// testSettings are the lifecycle's limits made short enough to wait out.
func testSettings() jobs.Settings {
	return jobs.Settings{
		AttemptLimit:   2 * time.Second,
		DeliveryWindow: time.Second,
		SBOMLimit:      400 * time.Millisecond,
		Margin:         500 * time.Millisecond,
		Attempts:       3,
		Lease:          5 * time.Second, // far longer than a stall of a busy machine; renewals come every 100ms
		Renewal:        100 * time.Millisecond,
		AgeLimit:       time.Hour,
		RetryDelays:    []time.Duration{20 * time.Millisecond, 40 * time.Millisecond},
		Poll:           20 * time.Millisecond,
		Sweep:          100 * time.Millisecond,
		Retention:      time.Hour,

		AgeCeiling:    3 * time.Hour,
		StoreLimit:    2 * time.Second, // a call that a busy machine stalls is not one that failed
		PoolSize:      jobs.WorkerPool,
		QueueLimit:    10_000,
		CallerShare:   1_000,
		QueueLogEvery: time.Minute,
		ResultLimit:   64 << 20,
	}
}

var errUnavailable = &net502{}

type net502 struct{}

func (*net502) Error() string { return "connection reset by peer" }

// ---- the job store, with ways to make it misbehave ----

// store is the real job store, where a test can intercept a call. A hook is given
// a function that makes the real call.
type store struct {
	*jobs.Store
	mu     sync.Mutex
	claims int
	sent   []time.Time // when each claim was sent
	renews []time.Time
	stages []string
	// Counts of the calls that reached the store's methods.
	delivers, fails, requeues atomic.Int32

	onClaim    func(ctx context.Context, real func() (*jobs.Claim, error)) (*jobs.Claim, error)
	onRenew    func(ctx context.Context, real func() error) error
	onSetStage func(ctx context.Context, stage string, real func() error) error
	onRequeue  func(ctx context.Context, real func() error) error
	onDeliver  func(ctx context.Context, held jobs.Held, real func() (jobs.Ending, error)) (jobs.Ending, error)
	onFail     func(ctx context.Context, real func() (jobs.Ending, error)) (jobs.Ending, error)
}

func (s *store) Claim(ctx context.Context, v jobs.ToolVersions) (*jobs.Claim, error) {
	s.mu.Lock()
	s.claims++
	s.sent = append(s.sent, time.Now())
	hook := s.onClaim
	s.mu.Unlock()
	real := func() (*jobs.Claim, error) { return s.Store.Claim(ctx, v) }
	if hook != nil {
		return hook(ctx, real)
	}
	return real()
}

func (s *store) Renew(ctx context.Context, h jobs.Held) error {
	s.mu.Lock()
	s.renews = append(s.renews, time.Now())
	hook := s.onRenew
	s.mu.Unlock()
	real := func() error { return s.Store.Renew(ctx, h) }
	if hook != nil {
		return hook(ctx, real)
	}
	return real()
}

func (s *store) SetStage(ctx context.Context, h jobs.Held, stage string) error {
	s.mu.Lock()
	s.stages = append(s.stages, stage)
	hook := s.onSetStage
	s.mu.Unlock()
	real := func() error { return s.Store.SetStage(ctx, h, stage) }
	if hook != nil {
		return hook(ctx, stage, real)
	}
	return real()
}

func (s *store) Requeue(ctx context.Context, h jobs.Held) error {
	s.requeues.Add(1)
	real := func() error { return s.Store.Requeue(ctx, h) }
	if s.onRequeue != nil {
		return s.onRequeue(ctx, real)
	}
	return real()
}

func (s *store) Deliver(ctx context.Context, h jobs.Held, body []byte, key string) (jobs.Ending, error) {
	s.delivers.Add(1)
	real := func() (jobs.Ending, error) { return s.Store.Deliver(ctx, h, body, key) }
	if s.onDeliver != nil {
		return s.onDeliver(ctx, h, real)
	}
	return real()
}

func (s *store) Fail(ctx context.Context, h jobs.Held) (jobs.Ending, error) {
	s.fails.Add(1)
	real := func() (jobs.Ending, error) { return s.Store.Fail(ctx, h) }
	if s.onFail != nil {
		return s.onFail(ctx, real)
	}
	return real()
}

// ---- stand-ins for the scanner, the registry, S3 and the host ----

type scanner struct {
	mu        sync.Mutex
	requests  []scanning.Request
	active    int
	maxActive int
	// scan makes the report; the default is a good scan.
	scan func(ctx context.Context, r scanning.Request) scanning.Report
	// ended is when the last scan returned.
	ended time.Time
}

func (s *scanner) Versions() scanning.Versions {
	return scanning.Versions{Syft: "1.57.2", Grype: "0.122.1", Trivy: "0.77.0"}
}

func (s *scanner) Scan(ctx context.Context, r scanning.Request) scanning.Report {
	s.mu.Lock()
	s.requests = append(s.requests, r)
	s.active++
	s.maxActive = max(s.maxActive, s.active)
	scan := s.scan
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.active--
		s.ended = time.Now()
		s.mu.Unlock()
	}()
	if r.OnStage != nil {
		r.OnStage(logging.StageCatalog, "")
		r.OnStage(logging.StageScanner, logging.ScannerGrype)
		r.OnStage(logging.StageScanner, logging.ScannerTrivy)
	}
	if scan != nil {
		return scan(ctx, r)
	}
	return goodReport()
}

func (s *scanner) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

var sbomDocument = []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)

func goodReport() scanning.Report {
	return scanning.Report{
		Cataloger:  result.CatalogerReport{Status: result.StatusSucceeded, Version: "1.57.2"},
		Configured: []string{"grype", "trivy"},
		Adapters: []result.AdapterReport{
			{Scanner: "grype", Version: "0.122.1", Status: result.StatusSucceeded},
			{Scanner: "trivy", Version: "0.77.0", Status: result.StatusSucceeded},
		},
		SBOM:            sbomDocument,
		CatalogDuration: 30 * time.Millisecond,
		ScannerDurations: map[logging.Scanner]time.Duration{
			logging.ScannerGrype: 20 * time.Millisecond, logging.ScannerTrivy: 25 * time.Millisecond,
		},
	}
}

// failedReport is a scan in which nothing worked.
func failedReport(workerFault bool) scanning.Report {
	return scanning.Report{
		Cataloger:  result.CatalogerReport{Status: result.StatusFailed, Version: "1.57.2"},
		Configured: []string{"grype", "trivy"},
		Adapters: []result.AdapterReport{
			{Scanner: "grype", Version: "0.122.1", Status: result.StatusFailed},
			{Scanner: "trivy", Version: "0.77.0", Status: result.StatusFailed},
		},
		WorkerFault: workerFault,
	}
}

type puller struct {
	mu    sync.Mutex
	pull  func(ctx context.Context, t jobs.Target, dir string) error
	calls int
}

func (p *puller) Pull(ctx context.Context, t jobs.Target, dir string) error {
	p.mu.Lock()
	p.calls++
	pull := p.pull
	p.mu.Unlock()
	if pull != nil {
		return pull(ctx, t, dir)
	}
	return nil
}

type sboms struct {
	mu    sync.Mutex
	put   func(ctx context.Context, key string, sbom []byte) error
	keys  []string
	calls int
}

func (s *sboms) Put(ctx context.Context, key string, sbom []byte) error {
	s.mu.Lock()
	s.calls++
	s.keys = append(s.keys, key)
	put := s.put
	s.mu.Unlock()
	if put != nil {
		return put(ctx, key, sbom)
	}
	return nil
}

type host struct {
	t       *testing.T
	root    string
	mu      sync.Mutex
	ready   func() error
	pin     func() error // fails the pin when it returns an error
	scratch func() error // fails making scratch space
	pins    int
	freed   int
	dirs    []string
	snaps   []string
}

func (h *host) Ready() error {
	h.mu.Lock()
	ready := h.ready
	h.mu.Unlock()
	if ready != nil {
		return ready()
	}
	return nil
}

func (h *host) Pin() (worker.Snapshot, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pin != nil {
		if err := h.pin(); err != nil {
			return worker.Snapshot{}, err
		}
	}
	h.pins++
	dir, err := os.MkdirTemp(h.root, "snapshot-")
	if err != nil {
		return worker.Snapshot{}, err
	}
	h.snaps = append(h.snaps, dir)
	return worker.Snapshot{
		ID: "snap-1", Path: dir, MaxDatabaseAge: 7 * 24 * time.Hour,
		Release: func() { h.mu.Lock(); h.freed++; h.mu.Unlock() },
	}, nil
}

func (h *host) Scratch() (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.scratch != nil {
		if err := h.scratch(); err != nil {
			return "", err
		}
	}
	dir, err := os.MkdirTemp(h.root, "scratch-")
	if err != nil {
		return "", err
	}
	h.dirs = append(h.dirs, dir)
	return dir, nil
}

// ---- the rig ----

type rig struct {
	t        *testing.T
	settings jobs.Settings
	conn     *pgx.Conn
	jobs     *store
	scanner  *scanner
	puller   *puller
	sboms    *sboms
	host     *host
	out      *syncBuffer
	log      *logging.Logger

	mu     sync.Mutex
	sleeps []time.Duration

	worker  *worker.Worker
	stop    context.CancelFunc
	done    chan error
	failure atomic.Pointer[error] // how the worker ended, when it ended badly
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// newRig makes a job store on its own database and a worker over it. The worker
// is not running until start.
func newRig(t *testing.T, change ...func(*rig)) *rig {
	t.Helper()
	r := &rig{t: t, settings: testSettings(), out: &syncBuffer{}}
	for _, c := range change {
		c(r)
	}
	url := newDatabase(t)
	if _, err := jobs.Migrate(t.Context(), url); err != nil {
		t.Fatal(err)
	}
	real, err := jobs.Open(t.Context(), url, r.settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(real.Close)
	r.conn = connect(t, url)
	r.jobs = &store{Store: real}
	r.scanner, r.puller, r.sboms = &scanner{}, &puller{}, &sboms{}
	r.host = &host{t: t, root: t.TempDir()}
	r.log = logging.New(logging.Config{Out: r.out, Service: logging.ServiceWorker, Version: "1.2.3", Instance: "worker-7"})
	return r
}

// begin builds the worker; a test sets what it needs of the rig first.
func (r *rig) begin() {
	r.t.Helper()
	w, err := worker.New(worker.Config{
		Jobs: r.jobs, Scanner: r.scanner, Puller: r.puller, SBOMs: r.sboms, Env: r.host,
		Log: r.log, Settings: r.settings, Node: "node-1", RetryEvery: 20 * time.Millisecond,
		Sleep: func(ctx context.Context, d time.Duration) {
			r.mu.Lock()
			r.sleeps = append(r.sleeps, d)
			r.mu.Unlock()
			select {
			case <-ctx.Done():
			case <-time.After(min(d, 5*time.Millisecond)):
			}
		},
	})
	if err != nil {
		r.t.Fatal(err)
	}
	r.worker = w
}

// start runs the worker until the test ends or stop is called.
func (r *rig) start() {
	r.t.Helper()
	if r.worker == nil {
		r.begin()
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.stop = cancel
	r.done = make(chan error, 1)
	go func() {
		err := r.worker.Run(ctx)
		if err != nil {
			r.failure.Store(&err)
		}
		r.done <- err
	}()
	r.t.Cleanup(func() {
		cancel()
		select {
		case <-r.done: //nolint:errcheck
		case <-time.After(15 * time.Second):
			r.t.Error("the worker did not stop")
		}
	})
}

func (r *rig) exec(sql string, args ...any) {
	r.t.Helper()
	if _, err := r.conn.Exec(context.Background(), sql, args...); err != nil {
		r.t.Fatal(err)
	}
}

func image(name string) jobs.Target {
	return jobs.Target{
		Registry: "registry.example.com", Repository: "team/" + name,
		Reference: "registry.example.com/team/" + name + ":1.0",
		Digest:    "sha256:" + strings.Repeat("a", 64), Platform: "linux/amd64",
	}
}

// submit queues a job for an image on behalf of a request with this correlation ID.
func (r *rig) submit(name, correlation string) string {
	r.t.Helper()
	s, err := r.jobs.Submit(context.Background(), image(name), jobs.Requester{
		CorrelationID: correlation, CorrelationSource: "gateway", Caller: "pipeline-" + correlation,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return s.ScanID
}

func (r *rig) job(id string) jobs.Job {
	r.t.Helper()
	j, err := r.jobs.Get(context.Background(), id)
	if err != nil {
		r.t.Fatal(err)
	}
	return j
}

// result is the result a job holds.
func (r *rig) result(id string) result.Result {
	r.t.Helper()
	j := r.job(id)
	if j.State != jobs.Done {
		r.t.Fatalf("job is %s, want DONE", j.State)
	}
	var out result.Result
	if err := json.Unmarshal(j.Result, &out); err != nil {
		r.t.Fatal(err)
	}
	return out
}

func gapCodes(res result.Result) []result.GapCode {
	var codes []result.GapCode
	for _, g := range res.Completeness.Gaps {
		codes = append(codes, g.Code)
	}
	return codes
}

// waitFor polls until the condition holds.
func (r *rig) waitFor(what string, condition func() bool) {
	r.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !condition() {
		if err := r.failure.Load(); err != nil {
			r.t.Fatalf("the worker stopped with an error while the test waited until %s: %v", what, *err)
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("gave up waiting until %s\nlog:\n%s", what, r.out.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// waitForState waits for the job to be in the state. A job that is done has its
// attempt's last line logged just after, so for it the wait goes on until that
// line is there, and what a test reads next is complete.
func (r *rig) waitForState(id string, state jobs.State) {
	r.t.Helper()
	r.waitFor("job is "+string(state), func() bool { return r.job(id).State == state })
	if state != jobs.Done {
		return
	}
	r.waitFor("the end of the attempt is logged", func() bool {
		for _, event := range []string{"scan.completed", "scan.failed"} {
			for _, e := range r.events(event) {
				if e["scan_id"] == id {
					return true
				}
			}
		}
		return false
	})
}

// settle gives the worker time to do what it should not, and then looks.
func settle() { time.Sleep(300 * time.Millisecond) }

func (r *rig) slept() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Duration(nil), r.sleeps...)
}

// events are the log lines of one kind.
func (r *rig) events(name string) []map[string]any {
	r.t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(r.out.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			r.t.Fatalf("log line is not JSON: %q", line)
		}
		if m["event"] == name {
			out = append(out, m)
		}
	}
	return out
}

func (r *rig) stageEvents(stage string) []map[string]any {
	var out []map[string]any
	for _, e := range r.events("stage.completed") {
		if e["stage"] == stage {
			out = append(out, e)
		}
	}
	return out
}

// pullFails makes every pull fail in the given way.
func (r *rig) pullFails(kind worker.PullKind) {
	r.puller.pull = func(context.Context, jobs.Target, string) error {
		return &worker.PullError{Kind: kind, Err: errUnavailable}
	}
}

// await waits for the code under test to signal.
func (r *rig) await(signal <-chan struct{}) {
	r.t.Helper()
	r.waitFor("the code under test signals", func() bool {
		select {
		case <-signal:
			return true
		default:
			return false
		}
	})
}
