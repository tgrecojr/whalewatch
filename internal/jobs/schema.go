package jobs

import (
	"context"
	"embed"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The schema's changes, applied in the order of their names. One that has been
// released is never edited; a later file changes what it made.
//
//go:embed schema/*.sql
var schema embed.FS

// schemaLock is the advisory lock under which the schema is changed.
const schemaLock = 0x7768616c65 // "whale"

// migrate applies the changes the database has not had. They are made in one
// transaction under one lock, so processes starting together take turns.
//
// @spec JOB-STORE-008
func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	files, err := fs.Glob(schema, "schema/*.sql")
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(schemaLock)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "CREATE TABLE IF NOT EXISTS schema_changes (name text PRIMARY KEY)"); err != nil {
			return err
		}
		for _, name := range files {
			var applied bool
			err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM schema_changes WHERE name = $1)", name).Scan(&applied)
			if err != nil {
				return err
			}
			if applied {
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
		}
		return nil
	})
}
