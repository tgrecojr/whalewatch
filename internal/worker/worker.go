// Package worker runs scan attempts: it claims a job, pulls and scans the image,
// stores the SBOM and the result, or sends the job back for another attempt.
package worker

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync/atomic"
	"time"

	"github.com/tgrecojr/whalewatch/internal/image"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/scanning"
	"github.com/tgrecojr/whalewatch/internal/snapshot/pin"
)

// Jobs is the part of the job store a worker uses.
type Jobs interface {
	Claim(ctx context.Context, versions jobs.ToolVersions) (*jobs.Claim, error)
	Renew(ctx context.Context, held jobs.Held) error
	SetStage(ctx context.Context, held jobs.Held, stage string) error
	Requeue(ctx context.Context, held jobs.Held) error
	Deliver(ctx context.Context, held jobs.Held, result []byte, sbomKey string) (jobs.Ending, error)
	Fail(ctx context.Context, held jobs.Held) (jobs.Ending, error)
	Get(ctx context.Context, scanID string) (jobs.Job, error)
	Ended(ctx context.Context, scanID string) (jobs.Ending, error)
}

// Scanner catalogs and scans a pulled image.
type Scanner interface {
	Scan(ctx context.Context, r scanning.Request) scanning.Report
	Versions() scanning.Versions
}

// Why a pull failed is defined in internal/image, which registry access shares.
type (
	// PullKind says why a pull failed.
	PullKind = image.PullKind
	// PullError is a failed pull. An error that is not a PullError counts as PullFailed.
	PullError = image.PullError
)

// Kinds of pull failure.
const (
	PullFailed            = image.PullFailed            // in a way that may pass
	PullNotFound          = image.PullNotFound          // the image does not exist
	PullRefused           = image.PullRefused           // access to it was refused
	PullLimitExceeded     = image.PullLimitExceeded     // it exceeds a safety limit
	PullFormatUnsupported = image.PullFormatUnsupported // its format cannot be read
	PullLocalFailure      = image.PullLocalFailure      // the worker could not store it
)

// Puller writes an image into dir as an OCI layout.
type Puller interface {
	Pull(ctx context.Context, target jobs.Target, dir string) error
}

// SBOMStore keeps an SBOM under a key.
type SBOMStore interface {
	Put(ctx context.Context, key string, sbom []byte) error
}

// Snapshot is a vulnerability data snapshot pinned for one attempt.
type Snapshot struct {
	ID             string
	Path           string
	MaxDatabaseAge time.Duration
	Release        func()
}

// Why a worker is not ready, beyond the reasons a snapshot gives. An Environment
// wraps one in what Ready returns.
var (
	// ErrScratchSpace: the scratch volume has less free than is required.
	ErrScratchSpace = errors.New("the scratch volume is short of space")
	// ErrScratchUnusable: the scratch volume cannot be measured or written.
	ErrScratchUnusable = errors.New("the scratch volume cannot be used")
)

// Environment is what the worker's host provides.
type Environment interface {
	// Ready fails unless a verified snapshot is held and there is scratch space.
	Ready() error
	// Pin pins the current snapshot.
	Pin() (Snapshot, error)
	// Scratch makes a new empty directory.
	Scratch() (string, error)
}

// Config is what a worker needs.
type Config struct {
	Jobs     Jobs
	Scanner  Scanner
	Puller   Puller
	SBOMs    SBOMStore
	Env      Environment
	Log      *logging.Logger
	Settings jobs.Settings
	Node     string

	NotReadyWait time.Duration // 1 minute when zero
	RetryEvery   time.Duration // between tries of a failed write; 1 second when zero
	// Sleep waits for d or until ctx ends. It is time-based when nil.
	Sleep func(ctx context.Context, d time.Duration)
}

// Worker runs attempts one at a time.
type Worker struct {
	config Config
	// since is when the attempt now running was claimed, in nanoseconds of Unix
	// time, and zero while none runs.
	since atomic.Int64
}

// Stuck reports whether an attempt has run for longer than any attempt may: past
// the time at which the job store takes its job as abandoned. Only a worker that
// has hung gets there, and only a restart ends it.
//
// @spec JOB-PROC-015
func (w *Worker) Stuck() bool {
	since := w.since.Load()
	set := w.config.Settings
	return since != 0 && time.Since(time.Unix(0, since)) > set.AttemptLimit+set.DeliveryWindow+set.Margin
}

// New returns a worker.
func New(config Config) (*Worker, error) {
	if err := config.Settings.Validate(); err != nil {
		return nil, err
	}
	if config.NotReadyWait == 0 {
		config.NotReadyWait = time.Minute
	}
	if config.RetryEvery == 0 {
		config.RetryEvery = time.Second
	}
	if config.Sleep == nil {
		config.Sleep = func(ctx context.Context, d time.Duration) {
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		}
	}
	return &Worker{config: config}, nil
}

// logNotReady says why the worker is not ready, when it is one of the three
// reasons database distribution gives, one of the scratch volume's, or that
// tools cannot be confined.
//
// @spec DIST-OBS-005, JOB-PROC-014, JOB-RETRY-015, SCAN-CONF-005
func (w *Worker) logNotReady(err error) {
	for sentinel, reason := range map[error]logging.ReasonCode{
		pin.ErrNoSnapshot: logging.ReasonNoSnapshot, pin.ErrUnsupportedSchema: logging.ReasonUnsupportedSchema,
		pin.ErrContended: logging.ReasonContended,
		ErrScratchSpace:  logging.ReasonNoScratchSpace, ErrScratchUnusable: logging.ReasonScratchUnusable,
		scanning.ErrConfinementUnavailable: logging.ReasonConfinementUnavailable,
	} {
		if errors.Is(err, sentinel) {
			w.notReady(reason)
			return
		}
	}
}

func (w *Worker) notReady(reason logging.ReasonCode) {
	w.config.Log.WorkerNotReady(logging.WorkerNotReadyEvent{Node: w.config.Node, Reason: reason})
}

// claimBackoffLimit is the longest a worker waits between claims that fail.
const claimBackoffLimit = 30 * time.Second

// Run works until ctx ends, and then finishes the attempt it has. Asking it to
// stop never stops an attempt: the attempt has its own deadline.
//
// @spec JOB-CLAIM-001, JOB-CLAIM-002, JOB-CLAIM-003, JOB-CLAIM-004, JOB-CLAIM-017, JOB-CLAIM-018, JOB-CLAIM-019
// @spec JOB-ATT-007
func (w *Worker) Run(ctx context.Context) error {
	c := w.config
	versions := c.Scanner.Versions()
	tools := jobs.ToolVersions{Syft: versions.Syft, Grype: versions.Grype, Trivy: versions.Trivy}
	failures := 0 // claims in a row that the store did not answer
	for ctx.Err() == nil {
		if err := c.Env.Ready(); err != nil {
			w.logNotReady(err)
			c.Sleep(ctx, c.NotReadyWait)
			continue
		}
		sent := time.Now()
		// A claim cut short by a stop may have been made all the same, and its job
		// would wait out a lease for nothing: the claim is let finish, and what it
		// gives is worked.
		asking, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.Settings.StoreLimit)
		claim, err := c.Jobs.Claim(asking, tools)
		cancel()
		switch {
		case err != nil:
			c.Log.DependencyFailed(logging.DependencyFailedEvent{
				Dependency: logging.DependencyPostgres, ErrorCode: logging.ErrorJobStoreUnavailable, Err: err,
			})
			c.Sleep(ctx, jitter(w.backoff(failures)))
			failures++
		case claim == nil:
			failures = 0
			c.Sleep(ctx, jitter(c.Settings.Poll))
		default:
			failures = 0
			if w.attempt(claim, sent, tools) {
				c.Sleep(ctx, c.NotReadyWait)
			}
		}
	}
	return nil
}

// backoff is how long to wait after a claim the store did not answer, before
// jitter: the poll interval, doubled for each failure before it, up to the limit.
func (w *Worker) backoff(failures int) time.Duration {
	wait, limit := w.config.Settings.Poll, max(claimBackoffLimit, w.config.Settings.Poll)
	for range failures {
		if wait *= 2; wait >= limit {
			return limit
		}
	}
	return min(wait, limit)
}

// jitter is a wait give or take half of it at random, so that workers do not
// look together.
func jitter(wait time.Duration) time.Duration {
	return wait/2 + rand.N(wait+1)
}
