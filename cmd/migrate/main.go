// Command migrate brings the job store's schema up to date and exits. It is the
// only program that changes the schema: the API and the workers check it and
// refuse one that is not theirs.
package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/tgrecojr/whalewatch/internal/envconf"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
)

// version is set when the binary is built.
var version = "dev"

const databaseVariable = "WHALEWATCH_DATABASE_URL"

func main() {
	os.Exit(run(context.Background(), os.Getenv, nil))
}

// run applies the schema changes the database has not had and returns the
// process's exit code: 0 when the schema is up to date, 1 otherwise. It logs to
// out, or to standard output when out is nil.
//
// @spec JOB-STORE-014, OBS-DATA-015, OBS-DATA-008
func run(ctx context.Context, getenv func(string) string, out io.Writer) int {
	instance, _ := os.Hostname() //nolint:errcheck // the host name is a label
	log := logging.Start(logging.Config{Out: out, Service: logging.ServiceMigrate, Version: version, Instance: instance})

	r := envconf.New(getenv)
	url := r.Required(databaseVariable)
	if err := r.Err(); err != nil {
		var bad *envconf.Error
		errors.As(err, &bad)
		log.ServiceRefused(bad.Names)
		return 1
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.ServiceStarted()
	applied, err := jobs.Migrate(ctx, url)
	if err != nil {
		log.DependencyFailed(logging.DependencyFailedEvent{
			Dependency: logging.DependencyPostgres, ErrorCode: logging.ErrorJobStoreUnavailable, Err: err,
		})
		log.ServiceStopping(stopReason(ctx))
		return 1
	}
	log.SchemaMigrated(applied)
	log.ServiceStopping(logging.ReasonCompleted)
	return 0
}

// stopReason is why a run that did not end as it should has ended.
func stopReason(ctx context.Context) logging.ReasonCode {
	if ctx.Err() != nil {
		return logging.ReasonShutdown
	}
	return logging.ReasonFailed
}
