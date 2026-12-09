package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
)

// submit answers POST /v1/scans: it checks the request in order, resolves the
// image, submits the job, and says where the job is.
//
// @spec API-ORD-001, API-SUB-001, API-SUB-002, API-EP-009
func (s *Server) submit(c *call) {
	if _, p := wait(c.r.URL.RawQuery); p != nil {
		p.write(c)
		return
	}
	sub, p := s.body(c)
	if c.closed {
		return
	}
	if p != nil {
		p.write(c)
		return
	}
	ref, ok := parseReference(sub.Reference)
	if !ok {
		s.refused(c, sub.Reference, logging.ReasonInvalidReference, nil)
		problem{status: http.StatusBadRequest, code: codeInvalidReference, message: "The reference is not a valid image reference naming its registry and a tag or digest."}.write(c)
		return
	}
	if !s.configured(ref.Registry) || !c.caller.MayUse(ref.Registry, ref.Repository) {
		s.rejected(c, logging.ReasonNotAuthorized, ref.String())
		problem{status: http.StatusForbidden, code: codeForbidden, message: messageForbidden}.write(c)
		return
	}

	began := time.Now()
	res, err := s.resolve(c.r.Context(), ref, sub.Platform)
	took := time.Since(began)
	if err != nil {
		s.resolveFailed(c, ref, err, took)
		return
	}

	target := jobs.Target{
		Registry: ref.Registry, Repository: ref.Repository, Reference: ref.String(),
		Digest: res.Digest, Platform: res.Platform,
	}
	submitted, err := s.cfg.Jobs.Submit(c.r.Context(), target, c.by())
	if err != nil {
		s.storeFailed(c, err)
		return
	}
	if s.cfg.Log != nil {
		event := logging.SubmissionEvent{
			Request: c.request(), ScanID: submitted.ScanID, Reference: ref.String(), Resolve: took,
			Image: logging.Image{Registry: ref.Registry, Repository: ref.Repository, Digest: res.Digest, Platform: res.Platform},
		}
		if submitted.Created {
			s.cfg.Log.ScanSubmitted(event)
		} else {
			s.cfg.Log.ScanAttached(event)
		}
	}
	s.answer(c, submitted.ScanID, false)
}

// read answers GET /v1/scans/{scan_id}.
//
// @spec API-ORD-002, API-EP-005, API-AUTHZ-006, API-AUTHZ-007
func (s *Server) read(c *call) {
	if _, p := wait(c.r.URL.RawQuery); p != nil {
		p.write(c)
		return
	}
	s.answer(c, c.scanID, true)
}

// answer says where a job is. When check is set the caller is checked against
// the job's repository first, and one who may not read it is told the job does
// not exist.
//
// @spec API-EP-002, API-EP-003, API-EP-004, API-EP-006, API-SUB-003, API-SUB-004
func (s *Server) answer(c *call, scanID string, check bool) {
	sum, err := s.cfg.Jobs.Summary(c.r.Context(), scanID)
	switch {
	case errors.Is(err, jobs.ErrNotFound):
		notFound().write(c)
		return
	case err != nil:
		s.storeFailed(c, err)
		return
	}
	if check && !c.caller.MayUse(sum.Registry, sum.Repository) {
		s.rejected(c, logging.ReasonNotAuthorized, "")
		notFound().write(c)
		return
	}
	switch sum.State {
	case jobs.Queued, jobs.Running:
		w := c.Header()
		w.Set("Location", pathScans+"/"+scanID)
		w.Set("Retry-After", "1")
		writeJSON(c, http.StatusAccepted, map[string]string{"scan_id": scanID, "status": string(sum.State)})
	case jobs.Failed:
		problem{status: http.StatusInternalServerError, code: codeScanFailed, scanID: scanID, message: "The scan failed. Submit the image again."}.write(c)
	default:
		// A finished job's result is returned by the reading of results, which
		// is not built yet.
		problem{status: http.StatusInternalServerError, code: codeInternal, message: "The result cannot be returned."}.write(c)
	}
}

// refused logs scan.rejected.
func (s *Server) refused(c *call, reference string, reason logging.ReasonCode, resolve *time.Duration) {
	if s.cfg.Log != nil {
		s.cfg.Log.ScanRejected(logging.ScanRejectedEvent{Request: c.request(), Reference: reference, Reason: reason, Resolve: resolve})
	}
}

// resolveFailed answers for an image that could not be resolved.
//
// @spec API-REF-004, API-REF-005, API-REF-007, API-REF-008, API-LOG-003
func (s *Server) resolveFailed(c *call, ref Reference, err error, took time.Duration) {
	var platform *PlatformError
	switch {
	case errors.Is(err, ErrImageNotFound):
		s.refused(c, ref.String(), logging.ReasonImageNotFound, &took)
		notFound().write(c)
	case errors.As(err, &platform):
		code, reason, message := codePlatformUnavail, logging.ReasonPlatformUnavailable, "The image has no such platform."
		if platform.Required {
			code, reason, message = codePlatformRequired, logging.ReasonPlatformRequired, "The image is for several platforms; name one."
		}
		s.refused(c, ref.String(), reason, &took)
		available := platform.Available
		if available == nil {
			available = []string{}
		}
		problem{status: http.StatusUnprocessableEntity, code: code, message: message, available: available}.write(c)
	default:
		s.refused(c, ref.String(), logging.ReasonRegistryUnavailable, &took)
		problem{status: http.StatusBadGateway, code: codeRegistryUnavail, message: "The registry could not be used to find the image. Try again."}.write(c)
	}
}

// storeFailed answers for a job store that cannot be used, and logs it.
//
// @spec API-LOG-005
func (s *Server) storeFailed(c *call, err error) {
	if s.cfg.Log != nil {
		s.cfg.Log.DependencyFailed(logging.DependencyFailedEvent{
			Dependency: logging.DependencyPostgres, ErrorCode: logging.ErrorJobStoreUnavailable, Err: err,
			CorrelationID: c.corr.ID, ScanID: c.scanID,
		})
	}
	unavailable().write(c)
}
