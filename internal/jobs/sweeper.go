package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// Sweeper looks after the jobs that no worker is finishing, and removes expired
// ones. Any number may run on one store.
type Sweeper struct {
	store *Store
	log   *logging.Logger

	mu sync.Mutex
	// Until then an expired lease is not taken for abandonment, so that workers
	// cut off along with this process can renew first.
	trustLeasesAt time.Time
	lost          bool // the database could not be reached
}

// NewSweeper returns a sweeper for a store.
//
// @spec JOB-SWEEP-005
func NewSweeper(store *Store, log *logging.Logger) *Sweeper {
	s := &Sweeper{store: store, log: log}
	s.distrustLeases()
	return s
}

func (s *Sweeper) distrustLeases() { s.trustLeasesAt = time.Now().Add(s.store.settings.Lease) }

// Run sweeps at the configured interval until the context ends.
//
// @spec JOB-SWEEP-001, JOB-QUEUE-006, OBS-DATA-007
func (s *Sweeper) Run(ctx context.Context) {
	ticker := time.NewTicker(s.store.settings.Sweep)
	defer ticker.Stop()
	for {
		// A database that stops answering must not hold up the sweeps after it.
		pass, cancel := context.WithTimeout(ctx, s.store.settings.Lease)
		err := s.Sweep(pass)
		cancel()
		if err != nil && ctx.Err() == nil {
			s.log.DependencyFailed(logging.DependencyFailedEvent{
				Dependency: logging.DependencyPostgres, ErrorCode: logging.ErrorJobStoreUnavailable, Err: err,
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Sweep makes one pass: it requeues or ends the jobs that are due for it,
// deletes expired ones, and logs the queue's depth if it is time to.
//
// @spec JOB-SWEEP-005, JOB-SWEEP-015, JOB-QUEUE-006
func (s *Sweeper) Sweep(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lost, err := s.sweep(ctx)
	if err == nil {
		err = s.reportDepth(ctx)
		lost = unreachable(ctx, err)
	}
	if lost {
		s.lost = true
		// Connections from before may be dead too.
		s.store.pool.Reset()
	}
	return err
}

// unreachable reports whether an error means the database could not be used,
// rather than that it refused one thing asked of it or that the pass, ctx, ran
// out of time over work it was able to do. Whatever fails once the pass's time
// has run out is put down to that: a database that is gone as well fails the
// next pass at its start.
func unreachable(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	var from *pgconn.PgError
	if !errors.As(err, &from) {
		return true
	}
	// Connection trouble, the server short of resources, or shutting down.
	return strings.HasPrefix(from.Code, "08") || strings.HasPrefix(from.Code, "53") || strings.HasPrefix(from.Code, "57")
}

// passLimit is how many jobs one pass requeues or ends; the rest wait for the next.
const passLimit = 500

// sweep makes a pass, and says whether the database was lost during it.
//
// @spec JOB-SWEEP-015, JOB-SWEEP-016
func (s *Sweeper) sweep(ctx context.Context) (lost bool, err error) {
	set := s.store.settings
	// Whether the database answers is asked on its own, so that a pass which is
	// only slow is not taken for one that lost it.
	ping, cancel := context.WithTimeout(ctx, set.StoreLimit)
	err = s.store.pool.Ping(ping)
	cancel()
	if err != nil {
		return ctx.Err() == nil, err
	}
	if s.lost {
		s.lost = false
		s.distrustLeases()
	}
	leases := time.Now().After(s.trustLeasesAt)

	rows, err := s.store.pool.Query(ctx,
		fmt.Sprintf("SELECT scan_id::text FROM jobs WHERE %s ORDER BY created_at LIMIT %d", due, passLimit),
		set.AgeLimit, set.AgeCeiling, leases)
	if err != nil {
		return unreachable(ctx, err), err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return unreachable(ctx, err), err
	}
	// One job's trouble does not keep the others from being looked after, nor
	// hide that the database was lost at a later one.
	var problems []error
	for _, id := range ids {
		if err := s.settle(ctx, id, leases); err != nil {
			problems = append(problems, err)
			if unreachable(ctx, err) {
				lost = true
				break
			}
			if ctx.Err() != nil {
				break
			}
		}
	}
	if !lost && ctx.Err() == nil {
		if err := s.deleteExpired(ctx); err != nil {
			problems = append(problems, err)
			lost = unreachable(ctx, err)
		}
	}
	return lost, errors.Join(problems...)
}

// A queued job is past its age once the limit has passed since its latest
// request, or the ceiling since it was created. A running job is abandoned when
// its lease has expired or its attempt is overdue, however recently it was
// renewed. $1 and $2 are the age limit and ceiling, and $3 says whether expired
// leases count yet.
//
// @spec JOB-SWEEP-003, JOB-SWEEP-004, JOB-SWEEP-009, JOB-SWEEP-010
const (
	abandoned = "state = 'RUNNING' AND (abandon_at <= now() OR ($3 AND lease_expires_at <= now()))"
	due       = "((state = 'QUEUED' AND " + pastAge + ") OR (" + abandoned + "))"
)

// reportDepth logs how long the queue is, if no sweeper has within the interval.
// The row that records when it was last logged is taken by one of them.
//
// @spec JOB-QUEUE-006, OBS-DATA-014
func (s *Sweeper) reportDepth(ctx context.Context) error {
	var queued, running int
	var oldest time.Duration
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			"UPDATE queue_report SET reported_at = now() WHERE reported_at <= now() - $1::interval",
			s.store.settings.QueueLogEvery)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errAlreadyReported
		}
		return tx.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE state = 'QUEUED'), count(*) FILTER (WHERE state = 'RUNNING'),
				coalesce(now() - min(created_at) FILTER (WHERE state = 'QUEUED'), interval '0')
			FROM jobs WHERE `+unended).Scan(&queued, &running, &oldest)
	})
	if errors.Is(err, errAlreadyReported) {
		return nil
	}
	if err != nil {
		return err
	}
	s.log.QueueDepth(logging.QueueDepthEvent{Queued: queued, Running: running, OldestQueued: oldest})
	return nil
}

var errAlreadyReported = errors.New("another sweeper logged the queue's depth in this interval")

// settle requeues or ends one job, if it is still due once its row is held. A
// job someone else holds is left for another pass.
//
// @spec JOB-SWEEP-002, JOB-SWEEP-006, JOB-SWEEP-007, JOB-SWEEP-008, JOB-SWEEP-014
func (s *Sweeper) settle(ctx context.Context, id string, leases bool) error {
	var report func()
	err := pgx.BeginFunc(ctx, s.store.pool, func(tx pgx.Tx) error {
		var j NotScanned
		var attempt int
		var stage string
		var old bool
		err := tx.QueryRow(ctx, `
			SELECT registry, repository, reference, digest, platform, syft_version, grype_version, trivy_version,
				coalesce(claimed_at, created_at), now(), attempt, stage, `+pastAge+`
			FROM jobs WHERE scan_id = $4 AND `+due+`
			FOR UPDATE SKIP LOCKED`, s.store.settings.AgeLimit, s.store.settings.AgeCeiling, leases, id,
		).Scan(&j.Target.Registry, &j.Target.Repository, &j.Target.Reference, &j.Target.Digest, &j.Target.Platform,
			&j.Versions.Syft, &j.Versions.Grype, &j.Versions.Trivy, &j.StartedAt, &j.CompletedAt,
			&attempt, &stage, &old)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		j.ScanID = id
		switch {
		case old:
			j.Failure = result.Failure{Code: result.GapScanTimeout, Component: "scan",
				Detail: "the scan was not finished while anyone was waiting for it"}
		case attempt >= s.store.settings.Attempts:
			j.Failure = result.Failure{Code: result.GapInternalError, Component: "scan",
				Detail: "no attempt to scan the image finished"}
		default:
			report, err = s.requeue(ctx, tx, id, attempt, stage)
			return err
		}
		report, err = s.end(ctx, tx, j)
		return err
	})
	// Logged only once the change is made.
	if err == nil && report != nil {
		report()
	}
	return err
}

// requeue takes a job from its worker, whose token no longer counts.
//
// @spec JOB-CLAIM-013, JOB-SWEEP-008, OBS-JOB-006, OBS-CORR-008
func (s *Sweeper) requeue(ctx context.Context, tx pgx.Tx, id string, attempt int, stage string) (func(), error) {
	_, err := tx.Exec(ctx, "UPDATE jobs SET lease_token = NULL, "+requeued(2)+" WHERE scan_id = $1",
		id, s.store.settings.RetryDelays)
	if err != nil {
		return nil, err
	}
	requests, err := requestsOf(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	return func() {
		s.log.ScanRequeued(logging.ScanRequeuedEvent{
			CorrelationID: starter(requests).CorrelationID, ScanID: id, Attempt: attempt,
			Reason: logging.ReasonLeaseExpired, Stage: logging.Stage(stage),
		})
	}, nil
}

// end gives a job the result of an image that was not scanned, or fails it if the
// database will not hold even that.
//
// @spec JOB-SWEEP-011, JOB-SWEEP-013, JOB-CLAIM-013, JOB-RETRY-010, JOB-STORE-005
// @spec OBS-JOB-008, OBS-JOB-011, OBS-JOB-012
func (s *Sweeper) end(ctx context.Context, tx pgx.Tx, j NotScanned) (func(), error) {
	r := j.Result()
	document, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	const ended = "lease_token = NULL, ended_at = now(), expires_at = now() + $2::interval"
	// In a savepoint, so that a refusal leaves the transaction usable.
	err = pgx.BeginFunc(ctx, tx, func(attempted pgx.Tx) error {
		_, err := attempted.Exec(ctx, "UPDATE jobs SET state = 'DONE', result = $3, "+ended+" WHERE scan_id = $1",
			j.ScanID, s.store.settings.Retention, document)
		return err
	})
	refused := refuses(err)
	if refused {
		_, err = tx.Exec(ctx, "UPDATE jobs SET state = 'FAILED', "+ended+" WHERE scan_id = $1",
			j.ScanID, s.store.settings.Retention)
	}
	if err != nil {
		return nil, err
	}
	ending, err := endingOf(ctx, tx, j.ScanID)
	if err != nil {
		return nil, err
	}
	image := logging.Image{Registry: ending.Registry, Repository: ending.Repository,
		Digest: ending.Digest, Platform: ending.Platform}
	starter, attached := ending.Logged()
	return func() {
		if refused {
			s.log.ScanFailed(logging.ScanFailedEvent{
				ScanID: j.ScanID, Image: image, Started: starter, Attached: attached, Attempt: ending.Attempt,
				Reason: logging.ReasonResultRefused, Stage: logging.Stage(ending.Stage), Total: ending.Total,
			})
			return
		}
		// An attempt that was abandoned recorded no stage durations.
		s.log.ScanCompleted(logging.ScanCompletedEvent{
			ScanID: j.ScanID, Image: image, Started: starter, Attached: attached, Attempt: ending.Attempt,
			Result: r, Total: ending.Total, QueueWait: ending.QueueWait,
		})
	}, nil
}

// Logged gives an ended job's requests as the logs name them: the one that
// started it, and those attached to it.
func (e Ending) Logged() (starter logging.Request, attached []logging.Request) {
	for i, r := range e.Requests {
		request := logging.Request{
			Correlation: logging.Correlation{ID: r.CorrelationID, Source: logging.CorrelationSource(r.CorrelationSource)},
			Caller:      r.Caller,
		}
		if i == 0 {
			starter = request
		} else {
			attached = append(attached, request)
		}
	}
	return starter, attached
}

// deleteExpired removes expired jobs and, with them, their requests. Their SBOMs
// are left to the bucket's lifecycle rule.
//
// @spec JOB-KEEP-003
func (s *Sweeper) deleteExpired(ctx context.Context) error {
	for {
		tag, err := s.store.pool.Exec(ctx, `
			DELETE FROM jobs WHERE scan_id IN (
				SELECT scan_id FROM jobs WHERE expires_at <= now() FOR UPDATE SKIP LOCKED LIMIT 500)`)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
	}
}
