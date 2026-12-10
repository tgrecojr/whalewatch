package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/tgrecojr/whalewatch/internal/auth"
	"github.com/tgrecojr/whalewatch/internal/envconf"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
)

// Settings are everything an API process is configured with.
type Settings struct {
	Listen            string
	DatabaseURL       string // never logged or written in an error
	KeysURL           string
	Issuer            string
	Audience          string
	Claim             string
	Registries        []string
	RegistryConfig    string // the path of the registry configuration file
	SBOMStore         string // s3://BUCKET[/PREFIX]; object storage checks its form
	CorrelationHeader string
	MaxWait           time.Duration
	MaxWaiters        int
	WatchEvery        time.Duration
	ResolveLimit      time.Duration
	LinkLifetime      time.Duration
	ShutdownLimit     time.Duration
	DrainDelay        time.Duration // served after being asked to stop; none when zero
	IdleTimeout       time.Duration
	Jobs              jobs.Settings
}

var (
	headerName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	// forbiddenCorrelationHeaders are read for another purpose, so a correlation
	// ID taken from one would be a different thing.
	forbiddenCorrelationHeaders = []string{
		"Authorization", "Content-Type", "Content-Length", "Content-Encoding", "Accept-Encoding", "Cookie", "Host",
	}
)

// SettingsFromEnv reads an API process's settings from environment variables,
// using the default for each that is not set. It refuses a process that lacks
// what it needs or is given a value that cannot be right, naming each setting
// at fault and never its value.
//
// @spec API-CFG-001, API-CFG-002, API-CFG-003, API-CFG-004, API-CORR-001
func SettingsFromEnv(getenv func(string) string) (Settings, error) {
	r := envconf.New(getenv)
	s := Settings{
		Listen:            r.String("WHALEWATCH_LISTEN", ":8080"),
		DatabaseURL:       r.Required("WHALEWATCH_DATABASE_URL"),
		KeysURL:           r.Required("WHALEWATCH_GATEWAY_KEYS_URL"),
		Issuer:            r.Required("WHALEWATCH_GATEWAY_ISSUER"),
		Audience:          r.Required("WHALEWATCH_GATEWAY_AUDIENCE"),
		Claim:             r.String("WHALEWATCH_ALLOWED_IMAGES_CLAIM", "repositories"),
		CorrelationHeader: r.String("WHALEWATCH_CORRELATION_HEADER", logging.DefaultCorrelationHeader),
		MaxWait:           r.Duration("WHALEWATCH_MAX_WAIT", 25*time.Second),
		MaxWaiters:        r.Positive("WHALEWATCH_MAX_WAITERS", 2000),
		WatchEvery:        r.Duration("WHALEWATCH_WATCH_INTERVAL", 250*time.Millisecond),
		ResolveLimit:      r.Duration("WHALEWATCH_RESOLVE_LIMIT", 10*time.Second),
		LinkLifetime:      r.Duration("WHALEWATCH_SBOM_LINK_LIFETIME", 15*time.Minute),
		ShutdownLimit:     r.Duration("WHALEWATCH_SHUTDOWN_LIMIT", 30*time.Second),
		DrainDelay:        r.Duration("WHALEWATCH_DRAIN_DELAY", 5*time.Second),
		IdleTimeout:       r.Duration("WHALEWATCH_IDLE_TIMEOUT", 5*time.Minute),
		Jobs:              jobs.ReadSettingsWithPool(r, jobs.APIPool),
	}
	if s.KeysURL != "" && !trustedKeysURL(s.KeysURL) {
		r.Fail("WHALEWATCH_GATEWAY_KEYS_URL", "must be an https URL, or an http URL of a loopback address")
	}
	if s.DatabaseURL != "" {
		if u, err := url.Parse(s.DatabaseURL); err != nil || u.Scheme == "" {
			r.Fail("WHALEWATCH_DATABASE_URL", "is not a URL")
		}
	}
	s.RegistryConfig = r.Required("WHALEWATCH_REGISTRY_CONFIG")
	s.SBOMStore = r.Required("WHALEWATCH_SBOM_STORE")
	if !headerName.MatchString(s.CorrelationHeader) {
		r.Fail("WHALEWATCH_CORRELATION_HEADER", "must be a header name")
	}
	for _, forbidden := range forbiddenCorrelationHeaders {
		if strings.EqualFold(s.CorrelationHeader, forbidden) {
			r.Fail("WHALEWATCH_CORRELATION_HEADER", "must not be a header the service reads for another purpose")
		}
	}
	return s, r.Err()
}

// trustedKeysURL reports whether keys fetched from the URL can be trusted to be
// the gateway's: whoever can answer for it can make tokens the API accepts, so
// it is fetched over TLS, or from the same host.
func trustedKeysURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		ip := net.ParseIP(u.Hostname())
		return u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	}
	return false
}

// Dependencies are what the API reaches outside itself.
type Dependencies struct {
	Resolver Resolver
	Signer   SBOMSigner
}

// Serve runs an API replica on a listener until ctx ends: the endpoints, the
// watcher, the sweeper, and the gateway's keys. When ctx ends it stops being
// ready at once, goes on serving for the drain delay, since the gateway sends
// requests until it has seen that, then answers the requests it has, and returns
// once they have ended or the shutdown limit has passed.
//
// @spec API-OPS-004, API-OPS-005, API-OPS-006, API-OPS-008, JOB-SWEEP-001, JOB-STORE-012, OBS-DATA-008
func Serve(ctx context.Context, s Settings, d Dependencies, l net.Listener, log *logging.Logger) error {
	store, err := jobs.Open(ctx, s.DatabaseURL, s.Jobs)
	if err != nil {
		code := logging.ErrorJobStoreUnavailable
		switch {
		case errors.Is(err, jobs.ErrSchemaBehind):
			code = logging.ErrorSchemaBehind
		case errors.Is(err, jobs.ErrSchemaAhead):
			code = logging.ErrorSchemaAhead
		}
		// The error is not returned as it is: it may hold the job store's URL.
		log.DependencyFailed(logging.DependencyFailedEvent{Dependency: logging.DependencyPostgres, ErrorCode: code, Err: err})
		return errors.New("the job store cannot be used")
	}
	defer store.Close()

	verifier := auth.New(auth.Config{KeysURL: s.KeysURL, Issuer: s.Issuer, Audience: s.Audience, Claim: s.Claim, Log: log})
	server := New(Config{
		Jobs: store, Resolver: d.Resolver, Auth: verifier, Log: log, Registries: s.Registries,
		CorrelationHeader: s.CorrelationHeader, ResolveLimit: s.ResolveLimit,
		Signer: d.Signer, LinkLifetime: s.LinkLifetime, MaxWait: s.MaxWait, MaxWaiters: s.MaxWaiters, WatchEvery: s.WatchEvery,
		StoreLimit: s.Jobs.StoreLimit, IdleTimeout: s.IdleTimeout,
	})

	background, stopBackground := context.WithCancel(context.WithoutCancel(ctx))
	watching, stopWatching := context.WithCancel(background)
	var tasks sync.WaitGroup
	served := make(chan error, 4)
	fail := func(err error) {
		select {
		case served <- err:
		default:
		}
	}
	for _, run := range []func(){
		func() { verifier.Run(background) },
		func() { jobs.NewSweeper(store, log).Run(background) },
		func() { server.Run(watching) },
	} {
		tasks.Add(1)
		// A replica whose background task has panicked would answer requests
		// it can no longer serve, so it stops with an error.
		log.GoOr("api.background", func() { defer tasks.Done(); run() }, func() { fail(errors.New("a background task failed")) })
	}
	defer func() { stopBackground(); tasks.Wait() }()

	srv := server.HTTP(s.Listen)
	log.GoOr("api.serve", func() { served <- srv.Serve(l) }, func() { fail(errors.New("the server failed")) })
	log.ServiceStarted()

	select {
	case err := <-served:
		log.ServiceStopping(logging.ReasonFailed)
		stopWatching()
		return err
	case <-ctx.Done():
	}
	log.ServiceStopping(logging.ReasonShutdown)
	server.Drain() // not ready from now on
	if s.DrainDelay > 0 {
		drained := time.NewTimer(s.DrainDelay)
		select {
		case err := <-served:
			drained.Stop()
			stopWatching()
			return err
		case <-drained.C:
		}
	}
	stopWatching() // waiting requests are answered
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.ShutdownLimit)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		_ = srv.Close() // what has not ended by the limit is cut off
	}
	return nil
}

// ready reports whether the replica can serve: it is not stopping, holds the
// gateway's keys, and its job store answers a ping within two seconds.
//
// @spec API-OPS-002, API-OPS-005
func (s *Server) ready(ctx context.Context) bool {
	if s.draining.Load() || s.watch.isStopping() || !s.cfg.Auth.Ready() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.cfg.Jobs.Ping(ctx) == nil
}

// health answers /healthz and /readyz, which need no token and are not logged
// as requests.
//
// @spec API-OPS-001, API-OPS-002, API-OPS-003
func (s *Server) health(w http.ResponseWriter, r *http.Request) bool {
	var answer func() bool
	switch r.URL.Path {
	case "/healthz":
		answer = func() bool { return true }
	case "/readyz":
		answer = func() bool { return s.ready(r.Context()) }
	default:
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		problem{status: http.StatusMethodNotAllowed, code: codeMethodNotAllowed, message: "That method is not served here.", allow: "GET, HEAD"}.write(w)
		return true
	}
	status, body := http.StatusOK, "ok"
	if !answer() {
		status, body = http.StatusServiceUnavailable, "not ready"
	}
	writeJSON(w, status, map[string]string{"status": body})
	return true
}
