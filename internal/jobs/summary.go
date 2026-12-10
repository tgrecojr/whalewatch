package jobs

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Summary is a job without its result.
type Summary struct {
	ScanID string
	Target
	State   State
	Attempt int
	SBOMKey string
}

// Summary reads a job that has not expired, without its result, so that a
// caller who needs only where the job is never loads one.
//
// @spec JOB-STORE-009
func (s *Store) Summary(ctx context.Context, scanID string) (Summary, error) {
	if !IsScanID(scanID) {
		return Summary{}, ErrNotFound
	}
	out := Summary{ScanID: scanID}
	err := s.pool.QueryRow(ctx, `
		SELECT registry, repository, reference, digest, platform, state, attempt, sbom_key
		FROM jobs WHERE scan_id = $1 AND `+alive, scanID,
	).Scan(&out.Registry, &out.Repository, &out.Reference, &out.Digest, &out.Platform,
		&out.State, &out.Attempt, &out.SBOMKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return Summary{}, ErrNotFound
	}
	return out, err
}

// EndedAmong says which of the jobs have ended and not expired, in one query.
// Names that are not scan IDs, and jobs that are not there, are left out.
//
// @spec JOB-STORE-010
func (s *Store) EndedAmong(ctx context.Context, scanIDs []string) ([]string, error) {
	valid := make([]string, 0, len(scanIDs))
	for _, id := range scanIDs {
		if IsScanID(id) {
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		return []string{}, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT scan_id::text FROM jobs
		WHERE scan_id = ANY($1::uuid[]) AND ended_at IS NOT NULL AND `+alive, valid)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
