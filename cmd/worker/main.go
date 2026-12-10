// Command worker runs a scan worker: it claims one job at a time, pulls the image,
// scans it, and stores the SBOM and the result, until it is told to stop.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tgrecojr/whalewatch/internal/confine"
	"github.com/tgrecojr/whalewatch/internal/envconf"
	"github.com/tgrecojr/whalewatch/internal/healthcheck"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/registry"
	"github.com/tgrecojr/whalewatch/internal/s3store"
	"github.com/tgrecojr/whalewatch/internal/scanning"
	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
	"github.com/tgrecojr/whalewatch/internal/worker"
)

// version is set when the binary is built.
var version = "dev"

const (
	nodeNameVariable = "WHALEWATCH_NODE_NAME"
	scratchVariable  = "WHALEWATCH_SCRATCH_DIR"
	listenVariable   = "WHALEWATCH_HEALTH_LISTEN"
	snapshotDirVar   = "WHALEWATCH_SNAPSHOT_DIR"
	headroom         = 2 << 30 // beyond the largest image, for the tools' own work
)

var nodeName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

// testHooks are what a test of the process may replace. main sets none.
type testHooks struct {
	Transport    http.RoundTripper // for registries, which refuse loopback addresses
	NotReadyWait time.Duration
	Listening    func(addr string) // told where the probes listen
	Confiner     scanning.Confiner // in place of the kernel's, which only Linux has
}

func main() {
	// A tool is run by this program started again as its launcher.
	if len(os.Args) > 1 && os.Args[1] == confine.Flag {
		os.Exit(confine.Main(os.Args[2:]))
	}
	if len(os.Args) == 2 && os.Args[1] == "--check" {
		os.Exit(check(os.Getenv))
	}
	os.Exit(run(context.Background(), os.Getenv, nil))
}

// checkAddress is where the check asks: the worker's own probe listener.
func checkAddress(getenv func(string) string) string {
	return healthcheck.Address(getenv(listenVariable), ":8081")
}

// check says whether the worker process is alive, from its probe address alone.
//
// @spec JOB-PROC-013
func check(getenv func(string) string) int {
	return healthcheck.Check(checkAddress(getenv))
}

// run is the worker process and returns its exit code: 0 after a stop, 1 when it
// cannot start. It logs to out, or to standard output when out is nil.
func run(ctx context.Context, getenv func(string) string, out io.Writer) int {
	return runWith(ctx, getenv, out, testHooks{})
}

// settings are everything the process reads from its environment.
type settings struct {
	jobs         jobs.Settings
	scanning     scanning.Config
	limits       registry.Limits
	registryFile string
	databaseURL  string
	sbomStore    s3store.Location
	endpoint     string
	snapshotDir  string
	maxAge       time.Duration
	scratch      string
	minFree      int64
	listen       string
	node         string
}

// read reads and checks every setting, and returns the names of those at fault.
func read(getenv func(string) string, host string) (settings, []string) {
	r := envconf.New(getenv)
	s := settings{
		jobs:         jobs.ReadSettings(r),
		scanning:     scanning.ReadConfig(r),
		limits:       registry.ReadLimits(r),
		registryFile: r.Required("WHALEWATCH_REGISTRY_CONFIG"),
		databaseURL:  r.Required("WHALEWATCH_DATABASE_URL"),
		snapshotDir:  r.String(snapshotDirVar, "/var/lib/whalewatch/snapshots"),
		maxAge:       r.Duration("WHALEWATCH_DATABASE_MAX_AGE", 48*time.Hour),
		scratch:      r.String(scratchVariable, os.TempDir()),
		listen:       r.String(listenVariable, ":8081"),
		node:         r.String(nodeNameVariable, host),
	}
	s.minFree = r.Size("WHALEWATCH_SCRATCH_MIN_FREE", s.limits.MaxImageBytes+headroom)
	var bad []string
	if err := r.Err(); err != nil {
		var e *envconf.Error
		if errors.As(err, &e) {
			bad = append(bad, e.Names...)
		}
	}
	if getenv(s3store.SBOMStoreVariable) != "" || !slices.Contains(bad, s3store.SBOMStoreVariable) {
		loc, err := s3store.ParseLocation(s3store.SBOMStoreVariable, getenv(s3store.SBOMStoreVariable))
		if err != nil {
			bad = append(bad, s3store.SBOMStoreVariable)
		}
		s.sbomStore = loc
	}
	endpoint, err := s3store.ParseEndpoint(getenv(s3store.EndpointVariable))
	if err != nil {
		bad = append(bad, s3store.EndpointVariable)
	}
	s.endpoint = endpoint
	if !nodeName.MatchString(s.node) {
		bad = append(bad, nodeNameVariable)
	}
	if s.registryFile != "" {
		if _, err := registry.LoadConfig(s.registryFile); err != nil {
			bad = append(bad, "WHALEWATCH_REGISTRY_CONFIG")
		}
	}
	slices.Sort(bad)
	return s, slices.Compact(bad)
}

// toolSettings are the variables that name a tool.
func toolSettings(tool string) []string {
	name := strings.ToUpper(tool)
	return []string{"WHALEWATCH_" + name + "_PATH", "WHALEWATCH_" + name + "_SHA256"}
}

// runWith is run with a test's hooks.
//
// @spec JOB-PROC-001, JOB-PROC-002, JOB-PROC-003, JOB-PROC-006, JOB-PROC-007, JOB-PROC-008, JOB-PROC-010, JOB-PROC-012
// @spec JOB-PROC-009, JOB-STORE-012, SCAN-CFG-001, SCAN-CFG-002
func runWith(ctx context.Context, getenv func(string) string, out io.Writer, hooks testHooks) int {
	host, _ := os.Hostname() //nolint:errcheck // the host name is a label
	log := logging.Start(logging.Config{Out: out, Service: logging.ServiceWorker, Version: version, Instance: host})

	// A setting that still holds the deployment's placeholder is at fault
	// wherever it is read.
	getenv, held := envconf.Guard(getenv)
	s, bad := read(getenv, host)
	if bad = envconf.Names(bad, held()...); len(bad) > 0 {
		log.ServiceRefused(bad)
		return 1
	}

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	confiner := hooks.Confiner
	if confiner == nil {
		launcher, err := confine.New()
		if err != nil {
			log.ServiceRefusedAfter(err)
			return 1
		}
		confiner = launcher
	}

	// The probes answer from here on.
	env := &environment{dir: s.snapshotDir, maxAge: s.maxAge, scratch: s.scratch, minFree: s.minFree, confiner: confiner}
	listener, err := net.Listen("tcp", s.listen)
	if err != nil {
		log.ServiceRefused([]string{listenVariable})
		return 1
	}
	if hooks.Listening != nil {
		hooks.Listening(listener.Addr().String())
	}
	srv := &http.Server{Handler: env.probes(), ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.ServerErrorLog()}
	log.Go("worker.probes", func() { _ = srv.Serve(listener) }) //nolint:errcheck // ends with Shutdown
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown) //nolint:errcheck // the process is ending
	}()

	// Only one worker uses the scratch directory, and what an earlier one left is its own.
	if err := os.MkdirAll(s.scratch, 0o700); err != nil {
		log.ServiceRefused([]string{scratchVariable})
		return 1
	}
	release, err := lockFile(filepath.Join(s.scratch, ".worker.lock"))
	if err != nil {
		log.ServiceRefused([]string{scratchVariable})
		return 1
	}
	defer release()
	if err := clearAttempts(s.scratch); err != nil {
		log.ServiceRefused([]string{scratchVariable})
		return 1
	}

	store, err := jobs.Open(ctx, s.databaseURL, s.jobs)
	if err != nil {
		jobs.LogOpenFailure(log, err)
		return 1
	}
	defer store.Close()
	conn, err := s3store.Connect(ctx, s3store.Options{Endpoint: s.endpoint})
	if err != nil {
		log.ServiceRefusedAfter(err)
		return 1
	}
	regConfig, err := registry.LoadConfig(s.registryFile)
	if err != nil {
		log.ServiceRefused([]string{"WHALEWATCH_REGISTRY_CONFIG"})
		return 1
	}
	s.scanning.Log, s.scanning.Confiner = log, confiner
	scanner, err := scanning.New(s.scanning)
	if err != nil {
		var names []string
		for _, tool := range scanning.FailedTools(err) {
			names = append(names, toolSettings(tool)...)
		}
		slices.Sort(names)
		log.ServiceRefused(slices.Compact(names))
		return 1
	}
	puller := registry.New(registry.Options{Config: regConfig, Limits: s.limits, Transport: hooks.Transport, Log: log})
	w, err := worker.New(worker.Config{
		Jobs: store, Scanner: scanner, Puller: puller, SBOMs: conn.SBOMs(s.sbomStore), Env: env,
		Log: log, Settings: s.jobs, Node: s.node, NotReadyWait: hooks.NotReadyWait,
	})
	if err != nil {
		log.ServiceRefusedAfter(err)
		return 1
	}

	var attempts hangs = w
	env.worker.Store(&attempts)
	env.running.Store(true)
	// @spec OBS-DATA-008
	log.ServiceStarted()
	failed, told := make(chan struct{}), make(chan struct{})
	log.GoOr("worker.stop", func() {
		defer close(told)
		select {
		case <-ctx.Done():
			env.stopping.Store(true)
			log.ServiceStopping(logging.ReasonShutdown)
		case <-failed:
		}
	}, func() { env.stopping.Store(true) })
	if err := w.Run(ctx); err != nil {
		close(failed)
		log.InternalError(logging.InternalErrorEvent{ErrorCode: logging.ErrorUnknown, Err: err})
		log.ServiceStopping(logging.ReasonFailed)
		return 1
	}
	<-told // the stop is logged before the process ends
	return 0
}

// clearAttempts removes what a worker that died left in the scratch directory.
func clearAttempts(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var problems []error
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "attempt-") {
			problems = append(problems, os.RemoveAll(filepath.Join(dir, e.Name())))
		}
	}
	return errors.Join(problems...)
}

// environment is what the worker's host provides: the node's snapshot, and scratch.
type environment struct {
	dir     string
	maxAge  time.Duration
	scratch string
	minFree int64
	// confiner says whether tools can be confined; a worker that cannot confine
	// them is never ready.
	confiner scanning.Confiner

	running  atomic.Bool
	stopping atomic.Bool
	busy     atomic.Int32          // attempts holding a snapshot
	worker   atomic.Pointer[hangs] // once there is one
}

// hangs is what the liveness probe asks of the worker.
type hangs interface{ Stuck() bool }

// Ready fails unless tools can be confined, a verified snapshot can be pinned,
// and the scratch volume has room. A failure of the scratch volume is one of the
// worker's two errors for it.
//
// @spec JOB-PROC-005, JOB-PROC-014, SCAN-CONF-005
func (e *environment) Ready() error {
	if err := e.confiner.Check(); err != nil {
		return err
	}
	if err := pin.Ready(e.dir); err != nil {
		return err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(e.scratch, &st); err != nil {
		return fmt.Errorf("%w: %w", worker.ErrScratchUnusable, err)
	}
	if free := int64(st.Bavail) * int64(st.Bsize); free < e.minFree { //nolint:gosec // block counts fit
		return fmt.Errorf("%w: it has %d bytes free, and %d are required", worker.ErrScratchSpace, free, e.minFree)
	}
	return nil
}

// Pin holds the node's current snapshot until the attempt releases it.
func (e *environment) Pin() (worker.Snapshot, error) {
	p, err := pin.Pin(e.dir, pin.Options{MaxAge: e.maxAge})
	if err != nil {
		return worker.Snapshot{}, err
	}
	e.busy.Add(1)
	var once atomic.Bool
	return worker.Snapshot{ID: p.ID, Path: p.Path, MaxDatabaseAge: p.MaxAge, Release: func() {
		p.Release()
		if once.CompareAndSwap(false, true) {
			e.busy.Add(-1)
		}
	}}, nil
}

// Scratch makes a new empty directory for one attempt.
//
// @spec JOB-PROC-004
func (e *environment) Scratch() (string, error) {
	return os.MkdirTemp(e.scratch, "attempt-")
}

// probes answers the pod's liveness and readiness probes.
//
// @spec JOB-PROC-006, JOB-PROC-015
func (e *environment) probes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		// An attempt that has outlasted every limit is hung, and a restart ends it.
		if running := e.worker.Load(); running != nil && (*running).Stuck() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		switch {
		case !e.running.Load(), e.stopping.Load():
			w.WriteHeader(http.StatusServiceUnavailable)
		case e.busy.Load() > 0, e.Ready() == nil:
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	return mux
}
