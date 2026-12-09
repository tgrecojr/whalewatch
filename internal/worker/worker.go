// Package worker runs scan attempts: it claims a job, pulls and scans the image,
// stores the SBOM and the result, or sends the job back for another attempt.
package worker

import (
	"context"
	"errors"
	"math/rand/v2"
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
type Worker struct{ config Config }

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

// logNotReady says why a snapshot cannot be pinned, when it is one of the three
// reasons database distribution gives.
//
// @spec DIST-OBS-005
func (w *Worker) logNotReady(err error) {
	for sentinel, reason := range map[error]logging.ReasonCode{
		pin.ErrNoSnapshot: logging.ReasonNoSnapshot, pin.ErrUnsupportedSchema: logging.ReasonUnsupportedSchema,
		pin.ErrContended: logging.ReasonContended,
	} {
		if errors.Is(err, sentinel) {
			w.config.Log.WorkerNotReady(logging.WorkerNotReadyEvent{Node: w.config.Node, Reason: reason})
			return
		}
	}
}

// Run works until ctx ends, and then finishes the attempt it has. Asking it to
// stop never stops an attempt: the attempt has its own deadline.
//
// @spec JOB-CLAIM-001, JOB-CLAIM-002, JOB-CLAIM-003, JOB-CLAIM-004, JOB-ATT-007
func (w *Worker) Run(ctx context.Context) error {
	c := w.config
	versions := c.Scanner.Versions()
	tools := jobs.ToolVersions{Syft: versions.Syft, Grype: versions.Grype, Trivy: versions.Trivy}
	for ctx.Err() == nil {
		if err := c.Env.Ready(); err != nil {
			w.logNotReady(err)
			c.Sleep(ctx, c.NotReadyWait)
			continue
		}
		sent := time.Now()
		claim, err := c.Jobs.Claim(ctx, tools)
		switch {
		case err != nil:
			if ctx.Err() == nil {
				c.Log.DependencyFailed(logging.DependencyFailedEvent{
					Dependency: logging.DependencyPostgres, ErrorCode: logging.ErrorJobStoreUnavailable, Err: err,
				})
			}
			c.Sleep(ctx, w.idle())
		case claim == nil:
			c.Sleep(ctx, w.idle())
		default:
			if w.attempt(claim, sent, tools) {
				c.Sleep(ctx, c.NotReadyWait)
			}
		}
	}
	return nil
}

// idle is how long to wait before looking for a job again: the poll interval,
// give or take half of it at random, so that workers do not look together.
func (w *Worker) idle() time.Duration {
	poll := w.config.Settings.Poll
	return poll/2 + rand.N(poll+1)
}
