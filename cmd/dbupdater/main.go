// Command dbupdater makes one run of the database updater and exits: it fetches
// the vulnerability databases with Grype and Trivy, verifies them, and publishes a
// signed snapshot to the snapshot store.
package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/s3store"
	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/updater"
	"github.com/tgrecojr/whalewatch/internal/snapshot/updater/toolfetch"
)

// version is set when the binary is built.
var version = "dev"

func main() {
	os.Exit(run(context.Background(), os.Getenv, nil))
}

// run makes one run from the environment and returns the process's exit code: 0
// when the run ended without an error, including one that published nothing, and 1
// when the process cannot start, the run failed or was refused, or the process was
// told to stop. It logs to out, or to standard output when out is nil.
//
// @spec DIST-UPD-002, DIST-UPD-026, DIST-UPD-027, DIST-UPD-028, DIST-UPD-030, DIST-UPD-034, DIST-CFG-001, DIST-CFG-002, DIST-CFG-003
func run(ctx context.Context, getenv func(string) string, out io.Writer) int {
	instance, _ := os.Hostname() //nolint:errcheck // the instance is a label
	log := logging.New(logging.Config{Out: out, Service: logging.ServiceDBUpdater, Version: version, Instance: instance})

	// Every setting at fault is named together, whichever check finds it.
	var at []string
	settings, key, err := updater.ParseSettings(getenv)
	var bad *snapshot.SettingsError
	switch {
	case errors.As(err, &bad):
		at = append(at, bad.Names...)
	case err != nil:
		log.ServiceRefusedAfter(err)
		return 1
	}
	// A store that is missing is already named; one that is there must be of its form.
	location, err := s3store.ParseLocation(s3store.SnapshotStoreVariable, getenv(s3store.SnapshotStoreVariable))
	if err != nil && !slices.Contains(at, s3store.SnapshotStoreVariable) {
		at = append(at, s3store.SnapshotStoreVariable)
	}
	endpoint, err := s3store.ParseEndpoint(getenv(s3store.EndpointVariable))
	if err != nil {
		at = append(at, s3store.EndpointVariable)
	}
	if len(at) > 0 {
		slices.Sort(at)
		log.ServiceRefused(at)
		return 1
	}

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	conn, err := s3store.Connect(ctx, s3store.Options{Endpoint: endpoint})
	if err != nil {
		log.ServiceRefusedAfter(err)
		return 1
	}
	scratch := os.TempDir()
	fetcher := toolfetch.New(toolfetch.Config{
		Scratch: scratch, GrypeDBURL: settings.GrypeDBURL,
		TrivyDBRepository: settings.TrivyDBRepository, TrivyJavaDBRepository: settings.TrivyJavaDBRepository,
		TrivyUsername: settings.TrivyUsername, TrivyPassword: settings.TrivyPassword,
	})
	// The tools are what reaches the internet and what the databases come through:
	// neither is run until its binary is the one the settings name.
	if err := fetcher.Verify(settings.GrypeSHA256, settings.TrivySHA256); err != nil {
		var wrong *toolfetch.DigestError
		if errors.As(err, &wrong) {
			log.ServiceRefused([]string{wrong.Setting})
		} else {
			log.ServiceRefusedAfter(err)
		}
		return 1
	}
	tools, err := fetcher.Versions(ctx)
	if err != nil {
		log.ServiceRefusedAfter(err)
		return 1
	}

	_, err = updater.New(updater.Config{
		Store: conn.Snapshots(location), Fetcher: fetcher, Key: key, KeyID: settings.SigningKeyID,
		Trusted: settings.Trusted, MaxAge: settings.MaxAge, Tools: tools, Scratch: scratch, Log: log,
	}).Run(ctx)
	if err != nil || ctx.Err() != nil {
		return 1
	}
	return 0
}
