// Command api runs a scan API replica.
package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tgrecojr/whalewatch/internal/api"
	"github.com/tgrecojr/whalewatch/internal/envconf"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/registry"
)

// version is set when the binary is built.
var version = "dev"

func main() {
	os.Exit(run(context.Background(), os.Getenv, nil))
}

// run starts a replica from the environment and returns the process's exit
// code: 0 after a clean stop, 1 when it cannot start or fails. It logs to out,
// or to standard output when out is nil.
//
// @spec API-CFG-003, API-CORR-001, OBS-DATA-010
func run(ctx context.Context, getenv func(string) string, out io.Writer) int {
	instance, _ := os.Hostname()
	log := logging.New(logging.Config{Out: out, Service: logging.ServiceAPI, Version: version, Instance: instance})

	settings, err := api.SettingsFromEnv(getenv)
	if err != nil {
		var bad *envconf.Error
		if errors.As(err, &bad) {
			log.ServiceRefused(bad.Names)
		} else {
			log.ServiceRefused(nil)
		}
		return 1
	}
	regConfig, err := registry.LoadConfig(settings.RegistryConfig)
	if err != nil {
		log.ServiceRefused([]string{"WHALEWATCH_REGISTRY_CONFIG"})
		return 1
	}
	reader := envconf.New(getenv)
	limits := registry.ReadLimits(reader)
	if err := reader.Err(); err != nil {
		var bad *envconf.Error
		if errors.As(err, &bad) {
			log.ServiceRefused(bad.Names)
		} else {
			log.ServiceRefused(nil)
		}
		return 1
	}
	settings.Registries = regConfig.Hosts()
	listener, err := net.Listen("tcp", settings.Listen)
	if err != nil {
		log.ServiceRefused([]string{"WHALEWATCH_LISTEN"})
		return 1
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// SBOM storage is built separately. Until it is, no SBOM link can be made.
	resolver := registry.New(registry.Options{Config: regConfig, Limits: limits, Log: log})
	deps := api.Dependencies{Resolver: resolver, Signer: unbuiltStorage{}}
	if err := api.Serve(ctx, settings, deps, listener, log); err != nil {
		log.InternalError(logging.InternalErrorEvent{ErrorCode: logging.ErrorUnknown, Err: err})
		return 1
	}
	return 0
}

type unbuiltStorage struct{}

func (unbuiltStorage) Link(string, time.Time) (string, error) {
	return "", errors.New("SBOM storage is not built")
}
