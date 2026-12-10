// Package image holds the values that cross between registry access and its
// two consumers, the scan API and the worker: a reference, what it resolved to,
// and the errors that say why a resolve or a pull failed. It imports none of
// the three, so that registry access needs neither of its consumers.
// See docs/intent/registry/registry-design.md.
package image

import (
	"context"
	"errors"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// A Reference is an image reference taken apart. The registry's host is lower
// case. At least one of Tag and Digest is set.
type Reference struct {
	Registry, Repository, Tag, Digest string
}

// String is the reference as the job records it.
func (r Reference) String() string {
	s := r.Registry + "/" + r.Repository
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

// Resolved is the image a reference names: its digest and the one platform
// whose manifest is to be scanned, as os/arch[/variant].
type Resolved struct {
	Digest, Platform string
}

// ErrImageNotFound is what a resolve returns when the registry says the image
// does not exist. Any other error is taken as the registry being unavailable.
var ErrImageNotFound = errors.New("image not found")

// PlatformError is what a resolve returns when it cannot choose a platform:
// the image has several and none was asked for (Required), or it lacks the one
// asked for.
type PlatformError struct {
	Required  bool
	Available []string // os/arch[/variant]
}

func (e *PlatformError) Error() string { return "platform not available" }

// ImageError is what a resolve returns when the image exists but cannot be
// scanned: its format is unsupported, or it is over a limit (Limit names which).
type ImageError struct {
	Limit  string // "layers", "layer_bytes", or "image_bytes"; empty for a format
	Reason string
}

func (e *ImageError) Error() string { return "image cannot be scanned" }

// PullKind says why a pull failed.
type PullKind int

// Kinds of pull failure.
const (
	PullFailed            PullKind = iota // in a way that may pass
	PullNotFound                          // the image does not exist
	PullRefused                           // access to it was refused
	PullLimitExceeded                     // it exceeds a safety limit
	PullFormatUnsupported                 // its format cannot be read
	PullLocalFailure                      // the worker could not store it
)

// PullError is a failed pull. An error that is not a PullError counts as PullFailed.
type PullError struct {
	Kind PullKind
	Code logging.ErrorCode // the stage's error code; derived from Kind when empty
	Err  error
}

func (e *PullError) Error() string { return e.Err.Error() }
func (e *PullError) Unwrap() error { return e.Err }

// Trace is what identifies, in the log, the request or scan a call to registry
// access belongs to. A resolve has no scan yet, so its ScanID is empty.
type Trace struct {
	CorrelationID, ScanID string
}

type traceKey struct{}

// WithTrace returns a context that carries the trace to registry access.
//
// @spec REG-OBS-007
func WithTrace(ctx context.Context, correlationID, scanID string) context.Context {
	return context.WithValue(ctx, traceKey{}, Trace{CorrelationID: correlationID, ScanID: scanID})
}

// TraceOf is the trace a context carries, empty when it carries none.
func TraceOf(ctx context.Context) Trace {
	t, _ := ctx.Value(traceKey{}).(Trace)
	return t
}
