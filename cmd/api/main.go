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

	"github.com/tgrecojr/whalewatch/internal/api"
	"github.com/tgrecojr/whalewatch/internal/envconf"
	"github.com/tgrecojr/whalewatch/internal/healthcheck"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/registry"
	"github.com/tgrecojr/whalewatch/internal/s3store"
)

// version is set when the binary is built.
var version = "dev"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--check" {
		os.Exit(check(os.Getenv))
	}
	os.Exit(run(context.Background(), os.Getenv, nil))
}

// checkAddress is where the check asks: the replica's own listener.
func checkAddress(getenv func(string) string) string {
	return healthcheck.Address(getenv("WHALEWATCH_LISTEN"), ":8080")
}

// check says whether the replica is alive, from its listen address alone.
//
// @spec API-OPS-007
func check(getenv func(string) string) int {
	return healthcheck.Check(checkAddress(getenv))
}

// run starts a replica from the environment and returns the process's exit
// code: 0 after a clean stop, 1 when it cannot start or fails. It logs to out,
// or to standard output when out is nil.
//
// @spec API-CFG-003, API-CORR-001, OBS-DATA-010, STORE-CFG-001
func run(ctx context.Context, getenv func(string) string, out io.Writer) int {
	instance, _ := os.Hostname()
	log := logging.Start(logging.Config{Out: out, Service: logging.ServiceAPI, Version: version, Instance: instance})

	// A setting that still holds the deployment's placeholder is at fault
	// wherever it is read.
	getenv, held := envconf.Guard(getenv)
	settings, err := api.SettingsFromEnv(getenv)
	if err != nil {
		var bad *envconf.Error
		if errors.As(err, &bad) {
			log.ServiceRefused(envconf.Names(bad.Names, held()...))
		} else {
			log.ServiceRefusedAfter(err)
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
			log.ServiceRefused(envconf.Names(bad.Names, held()...))
		} else {
			log.ServiceRefusedAfter(err)
		}
		return 1
	}
	settings.Registries = regConfig.Hosts()
	location, err := s3store.ParseLocation(s3store.SBOMStoreVariable, settings.SBOMStore)
	if err != nil {
		log.ServiceRefused([]string{s3store.SBOMStoreVariable})
		return 1
	}
	endpoint, err := s3store.ParseEndpoint(getenv(s3store.EndpointVariable))
	if err != nil {
		log.ServiceRefused([]string{s3store.EndpointVariable})
		return 1
	}
	if names := held(); len(names) > 0 {
		log.ServiceRefused(names)
		return 1
	}
	storage, err := s3store.Connect(ctx, s3store.Options{Endpoint: endpoint, LinkLifetime: settings.LinkLifetime})
	if errors.Is(err, s3store.ErrLinkLifetime) {
		// @spec STORE-CFG-007
		log.ServiceRefused([]string{"WHALEWATCH_SBOM_LINK_LIFETIME"})
		return 1
	}
	if err != nil {
		log.ServiceRefusedAfter(err)
		return 1
	}
	listener, err := net.Listen("tcp", settings.Listen)
	if err != nil {
		log.ServiceRefused([]string{"WHALEWATCH_LISTEN"})
		return 1
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	resolver := registry.New(registry.Options{Config: regConfig, Limits: limits, Log: log})
	deps := api.Dependencies{Resolver: resolver, Signer: storage.SBOMs(location)}
	if err := api.Serve(ctx, settings, deps, listener, log); err != nil {
		log.InternalError(logging.InternalErrorEvent{ErrorCode: logging.ErrorUnknown, Err: err})
		return 1
	}
	return 0
}
