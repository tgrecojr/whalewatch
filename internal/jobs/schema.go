package jobs

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// The schema's changes, applied in the order of their names. One that has been
// released is never edited; a later file changes what it made.
//
//go:embed schema/*.sql
var schema embed.FS

// schemaLock is the advisory lock under which the schema is changed.
const schemaLock = 0x7768616c65 // "whale"

// A schema this program cannot use.
var (
	// ErrSchemaBehind: the database has not had every change this program holds.
	ErrSchemaBehind = errors.New("the job store's schema is behind this program: run migrate")
	// ErrSchemaAhead: the database has had a change this program does not hold.
	ErrSchemaAhead = errors.New("the job store's schema is ahead of this program")
)

// LogOpenFailure logs why a process that only uses the job store could not open
// it: a schema that is not the program's as dependency.failed with its code, and
// anything else as a refusal no setting caused. The process then exits 1.
//
// @spec JOB-STORE-012
func LogOpenFailure(log *logging.Logger, err error) {
	code := logging.ErrorCode("")
	switch {
	case errors.Is(err, ErrSchemaBehind):
		code = logging.ErrorSchemaBehind
	case errors.Is(err, ErrSchemaAhead):
		code = logging.ErrorSchemaAhead
	default:
		log.ServiceRefusedAfter(err)
		return
	}
	log.DependencyFailed(logging.DependencyFailedEvent{Dependency: logging.DependencyPostgres, ErrorCode: code, Err: err})
}

func changes() ([]string, error) { return fs.Glob(schema, "schema/*.sql") }

// Migrate applies the schema changes the database has not had, and says how
// many it applied. They are made in one transaction under one lock, so runs at
// the same moment take turns. Only the migration program calls it.
//
// @spec JOB-STORE-008, JOB-STORE-014
func Migrate(ctx context.Context, url string) (int, error) {
	files, err := changes()
	if err != nil {
		return 0, err
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	applied := 0
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		applied = 0
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(schemaLock)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "CREATE TABLE IF NOT EXISTS schema_changes (name text PRIMARY KEY)"); err != nil {
			return err
		}
		for _, name := range files {
			var had bool
			err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM schema_changes WHERE name = $1)", name).Scan(&had)
			if err != nil {
				return err
			}
			if had {
				continue
			}
			change, err := schema.ReadFile(name)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(change)); err != nil {
				return fmt.Errorf("applying %s: %w", name, err)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO schema_changes (name) VALUES ($1)", name); err != nil {
				return err
			}
			applied++
		}
		return nil
	})
	return applied, err
}

// checkSchema fails unless the database has had exactly the changes this
// program holds. It changes nothing.
//
// @spec JOB-STORE-012, JOB-STORE-013
func checkSchema(ctx context.Context, pool *pgxpool.Pool) error {
	files, err := changes()
	if err != nil {
		return err
	}
	rows, err := pool.Query(ctx, "SELECT name FROM schema_changes")
	if err != nil {
		var from *pgconn.PgError
		if errors.As(err, &from) && from.Code == "42P01" { // no such table: nothing has been applied
			return ErrSchemaBehind
		}
		return err
	}
	had, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, name := range had {
		if !slices.Contains(files, name) {
			return ErrSchemaAhead
		}
	}
	for _, name := range files {
		if !slices.Contains(had, name) {
			return ErrSchemaBehind
		}
	}
	return nil
}
