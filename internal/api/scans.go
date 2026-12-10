package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/tgrecojr/whalewatch/internal/image"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// submit answers POST /v1/scans: it checks the request in order, resolves the
// image, submits the job, and says where the job is.
//
// @spec API-ORD-001, API-SUB-001, API-SUB-002, API-SUB-005, API-EP-009
func (s *Server) submit(c *call) {
	seconds, p := wait(c.r.URL.RawQuery)
	if p != nil {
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
	res, err := s.resolve(image.WithTrace(c.r.Context(), c.corr.ID, ""), ref, sub.Platform)
	took := time.Since(began)
	if err != nil {
		s.resolveFailed(c, ref, err, took)
		return
	}

	target := jobs.Target{
		Registry: ref.Registry, Repository: ref.Repository, Reference: ref.String(),
		Digest: res.Digest, Platform: res.Platform,
	}
	ctx, cancel := s.store(c.r.Context())
	submitted, err := s.cfg.Jobs.Submit(ctx, target, c.by())
	cancel()
	switch {
	case errors.Is(err, jobs.ErrQueueFull):
		s.refused(c, ref.String(), logging.ReasonQueueFull, &took)
		problem{status: http.StatusTooManyRequests, code: codeQueueFull, message: "The queue is full. Try again later."}.write(c)
		return
	case errors.Is(err, jobs.ErrCallerShare):
		s.refused(c, ref.String(), logging.ReasonCallerLimitReached, &took)
		problem{status: http.StatusTooManyRequests, code: codeCallerLimit, message: "This caller has as many unfinished scans as one caller may. Try again when some have finished."}.write(c)
		return
	case err != nil:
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
	s.settle(c, submitted.ScanID, s.waitFor(seconds), false)
}

// read answers GET /v1/scans/{scan_id}.
//
// @spec API-ORD-002, API-ORD-003, API-EP-005, API-AUTHZ-006, API-AUTHZ-007
func (s *Server) read(c *call) {
	seconds, p := wait(c.r.URL.RawQuery)
	if p != nil {
		p.write(c)
		return
	}
	// No job has an ID of another form, so neither the job store nor the watcher
	// is given one: the watcher asks about every ID it holds in one query, which
	// one that is not an ID would fail for every request waiting.
	if !jobs.IsScanID(c.scanID) {
		notFound().write(c)
		return
	}
	s.settle(c, c.scanID, s.waitFor(seconds), true)
}

// store bounds one call to the job store, so that a connection that has stopped
// answering fails the call and does not hold the request.
//
// @spec API-SUB-006
func (s *Server) store(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, s.cfg.StoreLimit)
}

// waitFor is how long a request that asks for seconds is to wait.
//
// @spec API-REQ-007
func (s *Server) waitFor(seconds int) time.Duration {
	if seconds <= 0 {
		return 0
	}
	if d := time.Duration(seconds) * time.Second; d < s.cfg.MaxWait {
		return d
	}
	return s.cfg.MaxWait
}

// settle answers for a job, waiting for it to end first when the request asks
// to and the replica has room. The request joins the watcher before it reads the
// job, so a job that ends in between is not missed. When check is set the
// caller is checked against the job's repository, and one who may not read it is
// told the job does not exist.
//
// @spec API-WAIT-001, API-WAIT-003, API-WAIT-004, API-AUTH-012
func (s *Server) settle(c *call, scanID string, wait time.Duration, check bool) {
	var w *waiter
	if wait > 0 {
		w = s.watch.join(scanID)
		defer w.leave()
	}
	sum, ok := s.summary(c, scanID, check)
	if !ok {
		return
	}
	if w != nil && !ended(sum.State) {
		// The wait outlasts the time allowed for reading the request.
		_ = http.NewResponseController(c).SetReadDeadline(time.Time{})
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-w.entry.ended:
		case <-timer.C:
		case <-s.watch.stopped:
		case <-c.r.Context().Done():
			c.left()
			return
		}
		if sum, ok = s.summary(c, scanID, false); !ok {
			return
		}
	}
	s.answer(c, sum)
}

func ended(state jobs.State) bool { return state == jobs.Done || state == jobs.Failed }

// summary reads where a job is, answering for one that is not there, one the
// caller may not read, and a job store that cannot be used.
//
// @spec API-EP-005, API-AUTHZ-006, API-SUB-003, API-WAIT-006
func (s *Server) summary(c *call, scanID string, check bool) (jobs.Summary, bool) {
	ctx, cancel := s.store(c.r.Context())
	sum, err := s.cfg.Jobs.Summary(ctx, scanID)
	cancel()
	switch {
	case errors.Is(err, jobs.ErrNotFound):
		notFound().write(c)
		return sum, false
	case err != nil:
		s.storeFailed(c, err)
		return sum, false
	}
	if check && !c.caller.MayUse(sum.Registry, sum.Repository) {
		s.rejected(c, logging.ReasonNotAuthorized, "")
		notFound().write(c)
		return sum, false
	}
	return sum, true
}

// answer says where a job is, or returns its result.
//
// @spec API-EP-002, API-EP-003, API-EP-004, API-EP-006, API-SUB-004
func (s *Server) answer(c *call, sum jobs.Summary) {
	switch sum.State {
	case jobs.Queued, jobs.Running:
		w := c.Header()
		w.Set("Location", pathScans+"/"+sum.ScanID)
		w.Set("Retry-After", "1")
		writeJSON(c, http.StatusAccepted, map[string]string{"scan_id": sum.ScanID, "status": string(sum.State)})
	case jobs.Failed:
		problem{status: http.StatusInternalServerError, code: codeScanFailed, scanID: sum.ScanID, message: "The scan failed. Submit the image again."}.write(c)
	default:
		s.result(c, sum.ScanID)
	}
}

// result returns a finished job's result.
//
// @spec API-EP-002, API-READ-008, OBS-API-011
func (s *Server) result(c *call, scanID string) {
	ctx, cancel := s.store(c.r.Context())
	job, err := s.cfg.Jobs.Get(ctx, scanID)
	cancel()
	switch {
	case errors.Is(err, jobs.ErrNotFound):
		notFound().write(c)
		return
	case err != nil:
		s.storeFailed(c, err)
		return
	}
	body, outcome, completeness, err := s.present(c, job)
	if err != nil {
		if s.cfg.Log != nil {
			s.cfg.Log.InternalError(logging.InternalErrorEvent{
				ErrorCode: logging.ErrorUnknown, Err: err, CorrelationID: c.corr.ID, ScanID: scanID,
			})
		}
		problem{status: http.StatusInternalServerError, code: codeInternal, message: "The result cannot be returned."}.write(c)
		return
	}
	writeResult(c, body)
	if s.cfg.Log != nil {
		s.cfg.Log.ResultRead(logging.ResultReadEvent{
			Request: c.request(), ScanID: scanID,
			Outcome: result.Outcome(outcome), Completeness: result.CompletenessStatus(completeness),
		})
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
// @spec API-REF-004, API-REF-005, API-REF-007, API-REF-008, API-REF-010, API-LOG-003, API-LOG-007, REG-OBS-005
func (s *Server) resolveFailed(c *call, ref Reference, err error, took time.Duration) {
	var platform *PlatformError
	var image *ImageError
	switch {
	case c.left():
		// The registry did not fail the caller: the caller left.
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
	case errors.As(err, &image):
		reason := logging.ReasonImageUnsupported
		if image.Limit != "" {
			reason = logging.ReasonImageLimitExceeded
		}
		s.refused(c, ref.String(), reason, &took)
		problem{status: http.StatusUnprocessableEntity, code: codeImageUnsupported, message: "The image cannot be scanned: its format is not supported or it is over a limit."}.write(c)
	default:
		s.refused(c, ref.String(), logging.ReasonRegistryUnavailable, &took)
		problem{status: http.StatusBadGateway, code: codeRegistryUnavail, message: "The registry could not be used to find the image. Try again."}.write(c)
	}
}

// storeFailed answers for a job store that cannot be used, and logs it, unless
// the call failed because the caller left.
//
// @spec API-LOG-005, API-LOG-007
func (s *Server) storeFailed(c *call, err error) {
	if c.left() {
		return
	}
	if s.cfg.Log != nil {
		s.cfg.Log.DependencyFailed(logging.DependencyFailedEvent{
			Dependency: logging.DependencyPostgres, ErrorCode: logging.ErrorJobStoreUnavailable, Err: err,
			CorrelationID: c.corr.ID, ScanID: c.scanID,
		})
	}
	unavailable().write(c)
}
