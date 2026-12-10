// Package jobs holds scan jobs: the requests waiting for them, who is working on
// each, and their results.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// State is where a job is in its life.
type State string

// The states. Done and Failed are final.
const (
	Queued  State = "QUEUED"
	Running State = "RUNNING"
	Done    State = "DONE"
	Failed  State = "FAILED"
)

var (
	// ErrNotHeld says that a write matched no job: it is not running under the
	// lease token given.
	ErrNotHeld = errors.New("the job is not held under this lease token")
	// ErrNotFound says that there is no such job, or that it has expired.
	ErrNotFound = errors.New("no such job")
	// ErrResultRefused says that the database rejects a result's content or size.
	ErrResultRefused = errors.New("the database refuses the result")
	// ErrResultTooLarge says that a result is larger than is kept. It is also an
	// ErrResultRefused.
	ErrResultTooLarge = fmt.Errorf("%w: it is larger than is kept", ErrResultRefused)
	// ErrQueueFull says that a submission would start a job and the queue is at
	// its limit.
	ErrQueueFull = errors.New("the queue is full")
	// ErrCallerShare says that a submission would start a job and its caller
	// has started as many unended jobs as one caller may.
	ErrCallerShare = errors.New("the caller has its share of unended jobs")
)

// maxRequests is how many requests a job records.
const maxRequests = 1000

// Target is what a request asks to have scanned.
type Target struct {
	Registry, Repository, Reference, Digest, Platform string
}

// Requester is who asked, for the logs.
type Requester struct {
	CorrelationID, CorrelationSource, Caller string
}

// Request is one request attached to a job.
type Request struct {
	Requester
	ArrivedAt time.Time
	Started   bool // it created the job
}

// Submission says which job a request is waiting for.
type Submission struct {
	ScanID  string
	Created bool // otherwise the request joined a job
}

// ToolVersions are those of the worker that claims a job.
type ToolVersions struct {
	Syft, Grype, Trivy string
}

// Held names a job and the lease token it is held under.
type Held struct {
	ScanID, Token string
}

// Claim is one attempt given to a worker.
type Claim struct {
	Held
	Target
	Scanners  []string
	Attempt   int
	Starter   Requester // of the request that created the job
	QueueWait time.Duration
}

// Job is a job as the store holds it.
type Job struct {
	ScanID string
	Target
	Scanners []string
	State    State
	Attempt  int
	Token    string // empty when no worker's claim, requeue, or ending left one
	Stage    string
	Versions ToolVersions

	// Zero where the job has not reached them.
	CreatedAt, LastRequestedAt, LastQueuedAt, ClaimedAt time.Time
	NotBefore, LeaseExpiresAt, ScanDeadline, AbandonAt  time.Time
	EndedAt, ExpiresAt                                  time.Time

	Result  []byte
	SBOMKey string
}

// Ending is what is to be logged when a job ends.
type Ending struct {
	ScanID string
	Target
	Attempt   int
	Stage     string
	Requests  []Request // the one that created the job first
	Total     time.Duration
	QueueWait time.Duration
}

// Store is the job store. Every time it records or compares is the database's.
//
// @spec JOB-STORE-001
type Store struct {
	pool     *pgxpool.Pool
	settings Settings
}

// Open connects to the database and checks that its schema is this program's.
// It changes nothing: Migrate does that. A schema this program cannot use is
// ErrSchemaBehind or ErrSchemaAhead.
//
// @spec JOB-STORE-012, JOB-STORE-013, JOB-STORE-015, JOB-STORE-016
func Open(ctx context.Context, url string, settings Settings) (*Store, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	// Joining and ending depend on a statement seeing what has been committed
	// while it waited for a lock, whatever the server's default is.
	config.ConnConfig.RuntimeParams["default_transaction_isolation"] = "read committed"
	config.MaxConns = int32(min(settings.PoolSize, 1<<15)) //nolint:gosec // bounded
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, err
	}
	// A pooler between here and the server may drop what was asked for above.
	var isolation string
	err = pool.QueryRow(ctx, "SHOW default_transaction_isolation").Scan(&isolation)
	if err == nil && isolation != "read committed" {
		err = errors.New("the job store's transactions would not run at read committed")
	}
	if err == nil {
		err = checkSchema(ctx, pool)
	}
	if err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool, settings: settings}, nil
}

// Close releases the store's connections.
func (s *Store) Close() { s.pool.Close() }

const unended = "state IN ('QUEUED', 'RUNNING')"

// Submit attaches a request to the unended job for its target, creating one if
// there is none. A submission that would create one is refused, as ErrQueueFull
// or ErrCallerShare, when the queue or its caller's share is at its limit.
//
// @spec JOB-JOIN-001, JOB-JOIN-002, JOB-JOIN-003, JOB-JOIN-004, JOB-JOIN-005, JOB-JOIN-006
// @spec JOB-QUEUE-001, JOB-QUEUE-002, JOB-QUEUE-003, JOB-QUEUE-004, JOB-QUEUE-005
// @spec JOB-STORE-002, JOB-STORE-007, OBS-CORR-007, OBS-JOB-010
func (s *Store) Submit(ctx context.Context, target Target, by Requester) (Submission, error) {
	// A turn finds neither a job to join nor room for a new one only when another
	// submission has just made one, which the next turn then joins.
	for {
		var out Submission
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			var err error
			out, err = s.submit(ctx, tx, target, by)
			return err
		})
		if errors.Is(err, errTryAgain) {
			continue
		}
		return out, err
	}
}

var errTryAgain = errors.New("another submission made the job first")

// over reports whether a count of jobs has reached a limit. The count stops at
// the limit, so it reads no more of the index than that.
func over(ctx context.Context, tx pgx.Tx, limit int, where string, args ...any) (bool, error) {
	var n int
	err := tx.QueryRow(ctx, fmt.Sprintf(
		"SELECT count(*) FROM (SELECT 1 FROM jobs WHERE %s LIMIT %d) AS counted", where, limit), args...).Scan(&n)
	return n >= limit, err
}

func (s *Store) submit(ctx context.Context, tx pgx.Tx, t Target, by Requester) (Submission, error) {
	target := []any{t.Registry, t.Repository, t.Reference, t.Digest, t.Platform}
	var out Submission
	// Locking the row waits out an ending in progress, after which it no longer
	// matches.
	err := tx.QueryRow(ctx, `
		SELECT scan_id::text FROM jobs
		WHERE registry = $1 AND repository = $2 AND reference = $3 AND digest = $4 AND platform = $5
		  AND scanners = '{grype,trivy}' AND `+unended+`
		FOR UPDATE`, target...).Scan(&out.ScanID)
	switch {
	case err == nil:
		_, err = tx.Exec(ctx, "UPDATE jobs SET last_requested_at = now() WHERE scan_id = $1", out.ScanID)
	case errors.Is(err, pgx.ErrNoRows):
		// Two submissions counting at one moment may both pass at the limit: the
		// limits bound the queue without making submissions wait on one another.
		full, countErr := over(ctx, tx, s.settings.QueueLimit, "state = 'QUEUED'")
		if countErr != nil {
			return Submission{}, countErr
		}
		if full {
			return Submission{}, ErrQueueFull
		}
		full, countErr = over(ctx, tx, s.settings.CallerShare, "started_by = $1 AND "+unended, by.Caller)
		if countErr != nil {
			return Submission{}, countErr
		}
		if full {
			return Submission{}, ErrCallerShare
		}
		out.Created = true
		err = tx.QueryRow(ctx, `
			INSERT INTO jobs (registry, repository, reference, digest, platform, started_by)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (registry, repository, reference, digest, platform, scanners) WHERE `+unended+`
			DO NOTHING
			RETURNING scan_id::text`, append(target, by.Caller)...).Scan(&out.ScanID)
		if errors.Is(err, pgx.ErrNoRows) {
			err = errTryAgain
		}
	}
	if err != nil {
		return Submission{}, err
	}
	// A job records only so many requests.
	_, err = tx.Exec(ctx, `
		INSERT INTO requests (scan_id, correlation_id, correlation_source, caller, started)
		SELECT $1, $2, $3, $4, $5
		WHERE (SELECT count(*) FROM requests WHERE scan_id = $1) < $6`,
		out.ScanID, by.CorrelationID, by.CorrelationSource, by.Caller, out.Created, maxRequests)
	return out, err
}

// wanted matches a job that is within its age: asked for within the age limit,
// $1, and created within the age ceiling, $2.
const (
	pastAge = "(last_requested_at <= now() - $1::interval OR created_at <= now() - $2::interval)"
	wanted  = "NOT " + pastAge
)

// requeued is what a requeue sets, with the retry delays as the statement's
// argument of that number.
//
// @spec JOB-RETRY-011
func requeued(delays int) string {
	return fmt.Sprintf(`state = 'QUEUED', last_queued_at = now(),
		not_before = now() + ($%[1]d::interval[])[least(attempt, cardinality($%[1]d::interval[]))]`, delays)
}

// starter is who started a job, from its requests in the order requestsOf gives.
func starter(requests []Request) Requester {
	if len(requests) == 0 {
		return Requester{}
	}
	return requests[0].Requester
}

// Claim takes the next job for a worker, or returns nil when there is none: the
// oldest queued job that is due and still wanted, passing over any that another
// claim is taking.
//
// @spec JOB-CLAIM-005, JOB-CLAIM-006, JOB-CLAIM-007, JOB-STORE-006
func (s *Store) Claim(ctx context.Context, versions ToolVersions) (*Claim, error) {
	var out *Claim
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		set := s.settings
		c := &Claim{}
		err := tx.QueryRow(ctx, `
			UPDATE jobs SET
				state = 'RUNNING', attempt = attempt + 1, stage = '', claimed_at = now(),
				lease_token = gen_random_uuid(), lease_expires_at = now() + $3::interval,
				scan_deadline_at = now() + $4::interval, abandon_at = now() + $5::interval,
				syft_version = $6, grype_version = $7, trivy_version = $8
			WHERE scan_id = (
				SELECT scan_id FROM jobs
				WHERE state = 'QUEUED' AND (not_before IS NULL OR not_before <= now())
				  AND `+wanted+`
				ORDER BY created_at, scan_id
				FOR UPDATE SKIP LOCKED
				LIMIT 1)
			RETURNING scan_id::text, lease_token::text, registry, repository, reference, digest, platform,
				scanners, attempt, claimed_at - last_queued_at`,
			set.AgeLimit, set.AgeCeiling, set.Lease, set.AttemptLimit, set.AttemptLimit+set.DeliveryWindow+set.Margin,
			versions.Syft, versions.Grype, versions.Trivy,
		).Scan(&c.ScanID, &c.Token, &c.Registry, &c.Repository, &c.Reference, &c.Digest, &c.Platform,
			&c.Scanners, &c.Attempt, &c.QueueWait)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		requests, err := requestsOf(ctx, tx, c.ScanID)
		if err != nil {
			return err
		}
		c.Starter, out = starter(requests), c
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// requestsOf are a job's requests, the one that created it first.
func requestsOf(ctx context.Context, tx pgx.Tx, scanID string) ([]Request, error) {
	rows, err := tx.Query(ctx, `
		SELECT correlation_id, correlation_source, caller, arrived_at, started FROM requests
		WHERE scan_id = $1 ORDER BY started DESC, id`, scanID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Request, error) {
		var r Request
		err := row.Scan(&r.CorrelationID, &r.CorrelationSource, &r.Caller, &r.ArrivedAt, &r.Started)
		return r, err
	})
}

// heldBy matches a job only while it runs under the token given as $2. The
// lease's time does not enter into it: until the job is taken away, its holder's
// work is good.
//
// @spec JOB-CLAIM-009, JOB-STORE-004
const heldBy = " WHERE scan_id = $1 AND state = 'RUNNING' AND lease_token::text = $2"

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// write changes a held job. $1 and $2 are the job and its token.
func write(ctx context.Context, db execer, held Held, set string, args ...any) error {
	if !IsScanID(held.ScanID) {
		return ErrNotHeld
	}
	tag, err := db.Exec(ctx, "UPDATE jobs SET "+set+heldBy, append([]any{held.ScanID, held.Token}, args...)...)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotHeld
	}
	return err
}

// IsScanID reports whether id has the form of a scan ID.
func IsScanID(id string) bool {
	var parsed pgtype.UUID
	return parsed.Scan(id) == nil
}

// Renew extends a held job's lease.
func (s *Store) Renew(ctx context.Context, held Held) error {
	return write(ctx, s.pool, held, "lease_expires_at = now() + $3::interval", s.settings.Lease)
}

// SetStage records the stage a held job has entered.
//
// @spec JOB-STORE-006
func (s *Store) SetStage(ctx context.Context, held Held, stage string) error {
	return write(ctx, s.pool, held, "stage = $3", stage)
}

// Requeue gives a held job back, to be tried again after the delay for the
// attempts it has had. It keeps its place by creation time, and its token, by
// which its holder can tell that the requeue took effect.
//
// @spec JOB-RETRY-011
func (s *Store) Requeue(ctx context.Context, held Held) error {
	return write(ctx, s.pool, held, requeued(3), s.settings.RetryDelays)
}

// Deliver ends a held job with its result, reading in the same transaction the
// requests to be told of it. A result larger than is kept is refused, as
// ErrResultTooLarge, without being sent.
//
// @spec JOB-ATT-005, JOB-STORE-003, JOB-STORE-018, JOB-KEEP-001
func (s *Store) Deliver(ctx context.Context, held Held, result []byte, sbomKey string) (Ending, error) {
	if int64(len(result)) > s.settings.ResultLimit {
		return Ending{}, ErrResultTooLarge
	}
	ending, err := s.end(ctx, held,
		"state = 'DONE', result = $3, sbom_key = $4, ended_at = now(), expires_at = now() + $5::interval",
		result, sbomKey, s.settings.Retention)
	if refuses(err) {
		refusal := ErrResultRefused
		if from := (*pgconn.PgError)(nil); errors.As(err, &from) && strings.HasPrefix(from.Code, "54") {
			refusal = ErrResultTooLarge // over a limit of the database's own
		}
		return Ending{}, fmt.Errorf("%w: %w", refusal, err)
	}
	return ending, err
}

// refuses reports whether an error says that what was written can never be: bad
// data, over a limit of the database, or against a constraint.
func refuses(err error) bool {
	var from *pgconn.PgError
	if !errors.As(err, &from) {
		return false
	}
	return strings.HasPrefix(from.Code, "22") || strings.HasPrefix(from.Code, "54") || from.Code == "23514"
}

// Fail ends a held job that can be given no result.
//
// @spec JOB-STORE-005
func (s *Store) Fail(ctx context.Context, held Held) (Ending, error) {
	return s.end(ctx, held, "state = 'FAILED', ended_at = now(), expires_at = now() + $3::interval",
		s.settings.Retention)
}

func (s *Store) end(ctx context.Context, held Held, set string, args ...any) (Ending, error) {
	var out Ending
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := write(ctx, tx, held, set, args...); err != nil {
			return err
		}
		var err error
		out, err = endingOf(ctx, tx, held.ScanID)
		return err
	})
	if err != nil {
		return Ending{}, err
	}
	return out, nil
}

// alive leaves out a job that has expired, deleted or not.
//
// @spec JOB-KEEP-002
const alive = "(expires_at IS NULL OR expires_at > now())"

func endingOf(ctx context.Context, tx pgx.Tx, scanID string) (Ending, error) {
	out := Ending{ScanID: scanID}
	err := tx.QueryRow(ctx, `
		SELECT registry, repository, reference, digest, platform, attempt, stage, ended_at - created_at,
			-- Queued until claimed, or until the end if not claimed since.
			CASE WHEN claimed_at >= last_queued_at THEN claimed_at ELSE ended_at END - last_queued_at
		FROM jobs WHERE scan_id = $1 AND ended_at IS NOT NULL AND `+alive, scanID,
	).Scan(&out.Registry, &out.Repository, &out.Reference, &out.Digest, &out.Platform,
		&out.Attempt, &out.Stage, &out.Total, &out.QueueWait)
	if errors.Is(err, pgx.ErrNoRows) {
		return Ending{}, ErrNotFound
	}
	if err != nil {
		return Ending{}, err
	}
	out.Requests, err = requestsOf(ctx, tx, scanID)
	return out, err
}

// Ended returns what is to be logged for a job that has ended.
func (s *Store) Ended(ctx context.Context, scanID string) (Ending, error) {
	if !IsScanID(scanID) {
		return Ending{}, ErrNotFound
	}
	var out Ending
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		out, err = endingOf(ctx, tx, scanID)
		return err
	})
	return out, err
}

// Get returns a job that has not expired.
//
// @spec JOB-KEEP-002, JOB-STORE-002, JOB-STORE-003, JOB-STORE-006
func (s *Store) Get(ctx context.Context, scanID string) (Job, error) {
	if !IsScanID(scanID) {
		return Job{}, ErrNotFound
	}
	var j Job
	var token *string
	var times [10]*time.Time
	into := []any{&j.ScanID, &j.Registry, &j.Repository, &j.Reference, &j.Digest, &j.Platform, &j.Scanners,
		&j.State, &j.Attempt, &token, &j.Stage, &j.Versions.Syft, &j.Versions.Grype, &j.Versions.Trivy,
		&j.Result, &j.SBOMKey}
	for i := range times {
		into = append(into, &times[i])
	}
	err := s.pool.QueryRow(ctx, `
		SELECT scan_id::text, registry, repository, reference, digest, platform, scanners,
			state, attempt, lease_token::text, stage, syft_version, grype_version, trivy_version,
			result, sbom_key,
			created_at, last_requested_at, last_queued_at, claimed_at, not_before,
			lease_expires_at, scan_deadline_at, abandon_at, ended_at, expires_at
		FROM jobs WHERE scan_id = $1 AND `+alive, scanID).Scan(into...)
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, err
	}
	if token != nil {
		j.Token = *token
	}
	for i, field := range []*time.Time{&j.CreatedAt, &j.LastRequestedAt, &j.LastQueuedAt, &j.ClaimedAt,
		&j.NotBefore, &j.LeaseExpiresAt, &j.ScanDeadline, &j.AbandonAt, &j.EndedAt, &j.ExpiresAt} {
		if times[i] != nil {
			*field = *times[i]
		}
	}
	return j, nil
}

// Ping reports whether the database answers within the context's time.
//
// @spec JOB-STORE-011
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }
