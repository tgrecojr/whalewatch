// Package api is the scan API: the HTTP endpoints through which a pipeline asks
// for an image to be scanned and reads the result.
package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tgrecojr/whalewatch/internal/auth"
	"github.com/tgrecojr/whalewatch/internal/image"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
)

// What a Resolver takes and returns is defined in internal/image, which
// registry access shares.
type (
	// A Reference is an image reference taken apart.
	Reference = image.Reference
	// Resolved is the image a reference names.
	Resolved = image.Resolved
	// PlatformError is what a Resolver returns when it cannot choose a platform.
	PlatformError = image.PlatformError
	// ImageError is what a Resolver returns when the image cannot be scanned.
	ImageError = image.ImageError
)

// ErrImageNotFound is what a Resolver returns when the registry says the image
// does not exist. Any other error is taken as the registry being unavailable.
var ErrImageNotFound = image.ErrImageNotFound

// A Resolver turns a reference into the one image to scan. It is registry
// access, which the API reaches only through this.
type Resolver interface {
	Resolve(ctx context.Context, ref Reference, platform string) (Resolved, error)
}

// An SBOMSigner makes a link to download a stored SBOM that works until
// expires. It signs locally and makes no call to S3, and stops waiting when ctx ends.
type SBOMSigner interface {
	Link(ctx context.Context, key string, expires time.Time) (string, error)
}

// Jobs is the job store as the API uses it.
type Jobs interface {
	Submit(ctx context.Context, target jobs.Target, by jobs.Requester) (jobs.Submission, error)
	Summary(ctx context.Context, scanID string) (jobs.Summary, error)
	Get(ctx context.Context, scanID string) (jobs.Job, error)
	EndedAmong(ctx context.Context, scanIDs []string) ([]string, error)
	Ping(ctx context.Context) error
}

// Config is what the API needs.
type Config struct {
	Jobs     Jobs
	Resolver Resolver
	Auth     *auth.Verifier
	Log      *logging.Logger

	Registries        []string      // those the service reaches, as host or host:port
	CorrelationHeader string        // "X-Correlation-ID" when empty
	ResolveLimit      time.Duration // 10 seconds when zero
	ReadTime          time.Duration // for a request's headers and body; 10 seconds when zero
	StoreLimit        time.Duration // for one call to the job store; 5 seconds when zero
	IdleTimeout       time.Duration // for a connection with no request on it; 5 minutes when zero

	Signer       SBOMSigner
	LinkLifetime time.Duration    // 15 minutes when zero
	MaxWait      time.Duration    // the longest a request may wait; 25 seconds when zero
	MaxWaiters   int              // requests waiting at once in a replica; 2,000 when zero
	WatchEvery   time.Duration    // 250 milliseconds when zero
	Now          func() time.Time // time.Now when nil; dates the SBOM links
}

const (
	maxURL     = 2 << 10
	maxHeaders = 8 << 10
	maxBody    = 4 << 10
	// hardHeaders is what the HTTP server reads of headers before it refuses
	// with an answer of its own; between maxHeaders and this, the API answers.
	hardHeaders = 64 << 10
)

// Server answers requests.
type Server struct {
	cfg        Config
	registries []string
	header     string
	watch      *watcher
	draining   atomic.Bool // asked to stop: not ready, and still serving
}

// Drain makes the server not ready from now on. It goes on answering requests.
//
// @spec API-OPS-005
func (s *Server) Drain() { s.draining.Store(true) }

// New returns a Server.
func New(cfg Config) *Server {
	if cfg.CorrelationHeader == "" {
		cfg.CorrelationHeader = logging.DefaultCorrelationHeader
	}
	if cfg.ResolveLimit <= 0 {
		cfg.ResolveLimit = 10 * time.Second
	}
	if cfg.ReadTime <= 0 {
		cfg.ReadTime = 10 * time.Second
	}
	if cfg.StoreLimit <= 0 {
		cfg.StoreLimit = 5 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.LinkLifetime <= 0 {
		cfg.LinkLifetime = 15 * time.Minute
	}
	if cfg.MaxWait <= 0 {
		cfg.MaxWait = 25 * time.Second
	}
	if cfg.MaxWaiters <= 0 {
		cfg.MaxWaiters = 2000
	}
	if cfg.WatchEvery <= 0 {
		cfg.WatchEvery = 250 * time.Millisecond
	}
	s := &Server{cfg: cfg, header: http.CanonicalHeaderKey(cfg.CorrelationHeader), watch: newWatcher(cfg.MaxWaiters)}
	for _, r := range cfg.Registries {
		s.registries = append(s.registries, strings.ToLower(r))
	}
	return s
}

// HTTP is an http.Server for the API on addr, with the limits on what it reads
// and on how long a connection may be held. An answer is cut off when it has
// not been written within the longest a request can rightly take: reading it,
// resolving its image, its wait, and a minute for the rest. A request whose
// request line cannot be parsed, or whose headers are over hardHeaders, never
// reaches the API: the answer is net/http's own, in its form and unlogged.
//
// @spec API-REQ-003, API-REQ-004, API-REQ-008, API-EP-011
func (s *Server) HTTP(addr string) *http.Server {
	srv := &http.Server{
		Addr: addr, Handler: s.Handler(),
		ReadTimeout:    s.cfg.ReadTime,
		WriteTimeout:   s.cfg.ReadTime + s.cfg.ResolveLimit + s.cfg.MaxWait + time.Minute,
		IdleTimeout:    s.cfg.IdleTimeout,
		MaxHeaderBytes: hardHeaders,
		ErrorLog:       s.cfg.Log.ServerErrorLog(), // no logger logs nothing
	}
	return srv
}

// configured reports whether the service reaches the registry.
func (s *Server) configured(registry string) bool { return slices.Contains(s.registries, registry) }
