// Package api is the scan API: the HTTP endpoints through which a pipeline asks
// for an image to be scanned and reads the result.
package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/tgrecojr/whalewatch/internal/auth"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
)

// A Reference is an image reference taken apart. The registry's host is lower
// case. At least one of Tag and Digest is set.
type Reference struct {
	Registry, Repository, Tag, Digest string
}

// Resolved is the image a reference names: its digest and the one platform
// whose manifest is to be scanned, as os/arch[/variant].
type Resolved struct {
	Digest, Platform string
}

// ErrImageNotFound is what a Resolver returns when the registry says the image
// does not exist. Any other error is taken as the registry being unavailable.
var ErrImageNotFound = errors.New("image not found")

// PlatformError is what a Resolver returns when it cannot choose a platform:
// the image has several and none was asked for (Required), or it lacks the one
// asked for.
type PlatformError struct {
	Required  bool
	Available []string // os/arch[/variant]
}

func (e *PlatformError) Error() string { return "platform not available" }

// ImageError is what a Resolver returns when the image exists but cannot be
// scanned: its format is unsupported, or it is over a limit (Limit names which).
type ImageError struct {
	Limit  string // "layers", "layer_bytes", or "image_bytes"; empty for a format
	Reason string
}

func (e *ImageError) Error() string { return "image cannot be scanned" }

// A Resolver turns a reference into the one image to scan. It is registry
// access, which the API reaches only through this.
type Resolver interface {
	Resolve(ctx context.Context, ref Reference, platform string) (Resolved, error)
}

// An SBOMSigner makes a link to download a stored SBOM that works until
// expires. It signs locally and makes no call to S3.
type SBOMSigner interface {
	Link(key string, expires time.Time) (string, error)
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
}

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

// HTTP is an http.Server for the API on addr, with the limits on what it reads.
//
// @spec API-REQ-003, API-REQ-004
func (s *Server) HTTP(addr string) *http.Server {
	srv := &http.Server{
		Addr: addr, Handler: s.Handler(),
		ReadTimeout:    s.cfg.ReadTime,
		MaxHeaderBytes: hardHeaders,
	}
	if s.cfg.Log != nil {
		srv.ErrorLog = s.cfg.Log.ServerErrorLog()
	}
	return srv
}

// configured reports whether the service reaches the registry.
func (s *Server) configured(registry string) bool { return slices.Contains(s.registries, registry) }
