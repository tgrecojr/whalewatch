package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tgrecojr/whalewatch/internal/image"
	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
	"github.com/tgrecojr/whalewatch/internal/scanning"
)

// attempt is one claim of one job.
type attempt struct {
	w     *Worker
	c     *jobs.Claim
	sent  time.Time
	tools jobs.ToolVersions
	// started is when the attempt's snapshot was pinned, which is when the scan
	// starts for judging how old its data is.
	started time.Time

	scanCtx    context.Context
	stopScan   context.CancelFunc
	lost       atomic.Bool // the job has been taken away
	delivering atomic.Bool // the attempt has begun to end the job

	stageMu sync.Mutex
	current logging.Stage // the last stage entered
	pending string        // the stage still to be recorded
	wake    chan struct{}

	pull, catalog, merge, sbomStore *time.Duration
	report                          *scanning.Report
	snapshot                        Snapshot
}

// attempt runs one claimed job and says whether the worker was at fault in it.
func (w *Worker) attempt(c *jobs.Claim, sent time.Time, tools jobs.ToolVersions) (atFault bool) {
	life, end := context.WithCancel(context.Background())
	a := &attempt{w: w, c: c, sent: sent, tools: tools, wake: make(chan struct{}, 1)}
	a.scanCtx, a.stopScan = context.WithDeadline(life, sent.Add(w.config.Settings.AttemptLimit))
	w.since.Store(sent.UnixNano())
	defer w.since.Store(0)
	var background sync.WaitGroup
	defer func() { end(); background.Wait() }()
	background.Add(2)
	a.log().Go("worker.renew_lease", func() { defer background.Done(); a.renewLease(life) })
	a.log().Go("worker.record_stages", func() { defer background.Done(); a.recordStages(life) })
	return a.run()
}

func (a *attempt) log() *logging.Logger { return a.w.config.Log }

func (a *attempt) correlation() string { return a.c.Starter.CorrelationID }

// try bounds one call to the job store, so that a connection that has stopped
// answering costs a try and not the time the caller has.
//
// @spec JOB-CLAIM-017
func (a *attempt) try(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, a.w.config.Settings.StoreLimit)
}

// removeScratch removes the attempt's scratch directory. What cannot be removed
// stays until the worker next starts, and is said, since it takes space that
// later attempts need.
func (a *attempt) removeScratch(root string) {
	if err := os.RemoveAll(root); err != nil {
		a.log().InternalError(logging.InternalErrorEvent{
			ErrorCode: logging.ErrorScratchNotRemoved, Err: err,
			CorrelationID: a.correlation(), ScanID: a.c.ScanID, Attempt: a.c.Attempt,
		})
	}
}

// run is the attempt itself.
//
// @spec JOB-ATT-001, JOB-ATT-003, JOB-ATT-006, OBS-JOB-001, OBS-CORR-008
// @spec JOB-RETRY-001, JOB-RETRY-003, JOB-RETRY-008, JOB-RETRY-012, JOB-RETRY-015
func (a *attempt) run() bool {
	cfg := a.w.config
	snapshot, pinErr := cfg.Env.Pin()
	if pinErr != nil {
		a.w.logNotReady(pinErr)
	}
	if pinErr == nil {
		a.started = time.Now()
		a.snapshot = snapshot
		defer func() {
			if snapshot.Release != nil {
				snapshot.Release()
			}
		}()
	}
	a.log().ScanStarted(logging.ScanStartedEvent{
		CorrelationID: a.correlation(), ScanID: a.c.ScanID, Image: a.image(), Attempt: a.c.Attempt,
		Node: cfg.Node, SnapshotID: snapshot.ID, QueueWait: a.c.QueueWait,
	})
	var root string
	var scratchErr error
	removeScratch := func() {}
	if pinErr == nil {
		if root, scratchErr = cfg.Env.Scratch(); scratchErr == nil {
			removeScratch = sync.OnceFunc(func() { a.removeScratch(root) })
			defer removeScratch()
		}
	}
	layout, work := filepath.Join(root, "image"), filepath.Join(root, "work")
	if pinErr == nil && scratchErr == nil {
		scratchErr = errors.Join(os.Mkdir(layout, 0o700), os.Mkdir(work, 0o700))
	}
	if pinErr == nil && scratchErr != nil {
		a.w.notReady(logging.ReasonScratchUnusable)
	}
	if pinErr != nil || scratchErr != nil {
		// The first attempts go to another worker; the last says what happened.
		a.notScannedOrRequeue(logging.ReasonWorkerNotReady, result.Failure{
			Code: result.GapInternalError, Component: "worker", Detail: "the worker could not prepare to scan the image",
		})
		return true
	}

	// The pull.
	a.enter(logging.StagePull)
	began := time.Now()
	pullErr := cfg.Puller.Pull(image.WithTrace(a.scanCtx, a.correlation(), a.c.ScanID), a.c.Target, layout)
	pulled := time.Since(began)
	a.pull = &pulled
	if a.lost.Load() {
		return false
	}
	timedOut := a.scanCtx.Err() != nil && errors.Is(a.scanCtx.Err(), context.DeadlineExceeded)
	status := result.StatusSucceeded
	switch {
	case pullErr == nil:
	case timedOut:
		status = result.StatusTimedOut
	default:
		status = result.StatusFailed
	}
	a.stageDone(logging.StagePull, "", status, pulled, pullCode(pullErr), pullErr)
	if pullErr != nil {
		return a.pullFailed(pullErr, timedOut)
	}

	// The scan.
	report := cfg.Scanner.Scan(a.scanCtx, scanning.Request{
		ScanID: a.c.ScanID, CorrelationID: a.correlation(), Attempt: a.c.Attempt,
		Layout: layout, Snapshot: snapshot.Path, Scratch: work, StartedAt: a.started,
		OnStage: func(stage logging.Stage, _ logging.Scanner) { a.enter(stage) },
	})
	if a.lost.Load() {
		return false
	}
	a.report = &report
	if report.Cataloger.Status != result.StatusNotRun {
		a.catalog = &report.CatalogDuration
	}
	if a.scanCtx.Err() != nil && errors.Is(a.scanCtx.Err(), context.DeadlineExceeded) {
		if !hasFailure(report.Failures, result.GapScanTimeout) {
			report.Failures = append(report.Failures, result.Failure{
				Code: result.GapScanTimeout, Component: "worker", Detail: "the attempt's time limit passed during the scan",
			})
		}
		a.deliver(&report, nil)
		if report.WorkerFault {
			a.w.notReady(logging.ReasonScanFault)
		}
		return report.WorkerFault
	}
	if !anySucceeded(report) {
		fault := report.WorkerFault
		if fault {
			a.w.notReady(logging.ReasonScanFault)
		} else {
			// Whether the worker can scan is asked with the attempt's own files gone:
			// an image that all but fills the volume is not the worker's fault. The
			// report holds the SBOM, so nothing delivered is lost with them.
			removeScratch()
			if err := cfg.Env.Ready(); err != nil {
				fault = true
				a.w.logNotReady(err)
			}
		}
		if fault {
			if a.c.Attempt < cfg.Settings.Attempts {
				a.requeue(logging.ReasonWorkerNotReady)
			} else {
				a.deliver(&report, nil)
			}
			return true
		}
	}
	a.deliver(&report, nil)
	return false
}

// pullCode is the error code of the pull stage: the one the puller chose, or the
// one its kind implies.
//
// @spec REG-OBS-001, REG-PULL-017
func pullCode(err error) logging.ErrorCode {
	if err == nil {
		return ""
	}
	pe := (*PullError)(nil)
	if !errors.As(err, &pe) {
		return logging.ErrorUnknown
	}
	if pe.Code != "" {
		return pe.Code
	}
	switch pe.Kind {
	case PullNotFound:
		return logging.ErrorImageNotFound
	case PullRefused:
		return logging.ErrorRegistryRefused
	case PullLimitExceeded:
		return logging.ErrorImageLimitExceeded
	case PullFormatUnsupported:
		return logging.ErrorImageFormatUnsupported
	case PullLocalFailure:
		return logging.ErrorInternal
	}
	return logging.ErrorUnknown
}

// pullFailed ends an attempt whose pull failed.
//
// @spec JOB-RETRY-002, JOB-RETRY-004, JOB-RETRY-005, JOB-RETRY-006, JOB-RETRY-013
func (a *attempt) pullFailed(err error, timedOut bool) bool {
	if timedOut {
		a.deliver(nil, &result.Failure{
			Code: result.GapScanTimeout, Component: "worker", Detail: "the attempt's time limit passed during the pull",
		})
		return false
	}
	kind := PullFailed
	if pe := (*PullError)(nil); errors.As(err, &pe) {
		kind = pe.Kind
	}
	failure := result.Failure{Code: result.GapImagePullFailed, Component: "registry"}
	switch kind {
	case PullNotFound:
		failure.Detail = "the image was not found"
	case PullRefused:
		failure.Detail = "access to the image was refused"
	case PullLimitExceeded:
		failure.Code, failure.Detail = result.GapImageLimitExceeded, "the image exceeds a safety limit"
	case PullFormatUnsupported:
		failure.Code, failure.Detail = result.GapImageFormatUnsupported, "the image's format cannot be read"
	case PullLocalFailure:
		// The worker's own disk failed it, and would fail the next job too.
		failure.Code, failure.Component, failure.Detail = result.GapInternalError, "worker", "the worker could not store the image"
		a.w.notReady(logging.ReasonScanFault)
		a.notScannedOrRequeue(logging.ReasonWorkerNotReady, failure)
		return true
	default:
		failure.Detail = "the image could not be pulled"
		a.notScannedOrRequeue(logging.ReasonPullFailed, failure)
		return false
	}
	a.deliver(nil, &failure)
	return false
}

// notScannedOrRequeue sends the job back, or on the last attempt delivers the
// result of an image that was not scanned.
func (a *attempt) notScannedOrRequeue(reason logging.ReasonCode, failure result.Failure) {
	if a.c.Attempt < a.w.config.Settings.Attempts {
		a.requeue(reason)
		return
	}
	a.deliver(nil, &failure)
}

func hasFailure(failures []result.Failure, code result.GapCode) bool {
	for _, f := range failures {
		if f.Code == code {
			return true
		}
	}
	return false
}

func anySucceeded(r scanning.Report) bool {
	for _, adapter := range r.Adapters {
		if adapter.Status == result.StatusSucceeded {
			return true
		}
	}
	return false
}

func (a *attempt) image() logging.Image {
	t := a.c.Target
	return logging.Image{Registry: t.Registry, Repository: t.Repository, Digest: t.Digest, Platform: t.Platform}
}

// stageDone logs a stage that ended.
//
// @spec OBS-JOB-002
func (a *attempt) stageDone(stage logging.Stage, scanner logging.Scanner, status result.Status, d time.Duration, code logging.ErrorCode, err error) {
	e := logging.StageCompletedEvent{
		CorrelationID: a.correlation(), ScanID: a.c.ScanID, Attempt: a.c.Attempt,
		Stage: stage, Scanner: scanner, Status: status, Duration: d,
	}
	if status != result.StatusSucceeded {
		e.ErrorCode, e.Err = code, err
	}
	a.log().StageCompleted(e)
}

// ---- keeping the job's record ----

// enter notes the stage the attempt has reached. Recording it never holds the
// attempt up: only the latest is kept for the writer to take.
//
// @spec JOB-CLAIM-015, OBS-JOB-005
func (a *attempt) enter(stage logging.Stage) {
	a.stageMu.Lock()
	a.current, a.pending = stage, string(stage)
	a.stageMu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *attempt) lastStage() logging.Stage {
	a.stageMu.Lock()
	defer a.stageMu.Unlock()
	return a.current
}

func (a *attempt) recordStages(life context.Context) {
	for {
		select {
		case <-life.Done():
			return
		case <-a.wake:
		}
		a.stageMu.Lock()
		stage := a.pending
		a.pending = ""
		a.stageMu.Unlock()
		if stage == "" {
			continue
		}
		ctx, cancel := a.try(life)
		err := a.w.config.Jobs.SetStage(ctx, a.c.Held, stage)
		cancel()
		if errors.Is(err, jobs.ErrNotHeld) {
			a.mismatch(life)
		}
	}
}

// renewLease extends the lease on every interval while the attempt lasts. A
// renewal that fails is not left to the next interval, by which the lease may
// have ended: it is tried again until one succeeds.
//
// @spec JOB-CLAIM-008, JOB-CLAIM-016
func (a *attempt) renewLease(life context.Context) {
	tick := time.NewTicker(a.w.config.Settings.Renewal)
	defer tick.Stop()
	for {
		select {
		case <-life.Done():
			return
		case <-tick.C:
		}
		for {
			ctx, cancel := a.try(life)
			err := a.w.config.Jobs.Renew(ctx, a.c.Held)
			cancel()
			if err == nil {
				break
			}
			if errors.Is(err, jobs.ErrNotHeld) {
				a.mismatch(life)
				break
			}
			select {
			case <-life.Done():
				return
			case <-time.After(a.w.config.RetryEvery):
			}
		}
	}
}

// mismatch is called when a renewal or stage record matched no job. If the job
// is no longer this worker's the scan is stopped. Once the attempt has begun to
// end the job, only that decides what is logged.
//
// @spec JOB-CLAIM-011, JOB-CLAIM-014
func (a *attempt) mismatch(life context.Context) {
	if a.delivering.Load() {
		return
	}
	ctx, cancel := a.try(life)
	defer cancel()
	job, err := a.w.config.Jobs.Get(ctx, a.c.ScanID)
	if err != nil && !errors.Is(err, jobs.ErrNotFound) {
		return
	}
	if err != nil || job.Token != a.c.Token || job.State != jobs.Running {
		a.markLost()
	}
}

func (a *attempt) markLost() {
	a.lost.Store(true)
	a.stopScan()
}

// ---- ending the job ----

type written int

const (
	applied  written = iota
	taken            // the job is no longer this worker's
	gaveUp           // the window ended before the store answered
	refused          // the database rejected the result
	tooLarge         // the result is larger than is kept
)

// write makes one write to the job store, trying again after any failure, or
// any try that outlasts its limit, until ctx ends. A write that matches nothing
// is applied if the job holds this worker's token in the state the write was
// making, and otherwise the job has been taken away.
//
// @spec JOB-CLAIM-010, JOB-CLAIM-011, JOB-CLAIM-012, JOB-CLAIM-017
func (a *attempt) write(ctx context.Context, intended jobs.State, limit time.Duration, do func(context.Context) error) written {
	for {
		try, cancel := context.WithTimeout(ctx, limit)
		err := do(try)
		cancel()
		switch {
		case err == nil:
			return applied
		case errors.Is(err, jobs.ErrResultTooLarge):
			return tooLarge
		case errors.Is(err, jobs.ErrResultRefused):
			return refused
		case errors.Is(err, jobs.ErrNotHeld):
			try, cancel := a.try(ctx)
			job, getErr := a.w.config.Jobs.Get(try, a.c.ScanID)
			cancel()
			switch {
			case getErr == nil && job.Token == a.c.Token && job.State == intended:
				return applied
			case getErr == nil || errors.Is(getErr, jobs.ErrNotFound):
				a.markLost()
				return taken
			}
		}
		if ctx.Err() != nil {
			return gaveUp
		}
		select {
		case <-ctx.Done():
			return gaveUp
		case <-time.After(a.w.config.RetryEvery):
		}
	}
}

// window is the delivery window, beginning now.
func (a *attempt) window() (context.Context, context.CancelFunc) {
	a.delivering.Store(true)
	return context.WithTimeout(context.Background(), a.w.config.Settings.DeliveryWindow)
}

// requeue gives the job back.
//
// @spec JOB-RETRY-005, JOB-RETRY-007, JOB-RETRY-012, OBS-JOB-006
func (a *attempt) requeue(reason logging.ReasonCode) {
	window, cancel := a.window()
	defer cancel()
	requeue := func(ctx context.Context) error { return a.w.config.Jobs.Requeue(ctx, a.c.Held) }
	switch a.write(window, jobs.Queued, a.w.config.Settings.StoreLimit, requeue) {
	case applied:
		a.log().ScanRequeued(logging.ScanRequeuedEvent{
			CorrelationID: a.correlation(), ScanID: a.c.ScanID, Attempt: a.c.Attempt, Reason: reason, Stage: a.lastStage(),
		})
	case gaveUp:
		a.storeUnavailable(nil)
	}
}

func (a *attempt) storeUnavailable(err error) {
	a.log().DependencyFailed(logging.DependencyFailedEvent{
		Dependency: logging.DependencyPostgres, ErrorCode: logging.ErrorJobStoreUnavailable, Err: err,
		CorrelationID: a.correlation(), ScanID: a.c.ScanID,
	})
}

// deliver stores the SBOM and then the result, which is of a scan's report or,
// when the image was not scanned, of the failure alone.
//
// @spec JOB-ATT-002, JOB-ATT-009, JOB-RETRY-009, JOB-RETRY-010, JOB-RETRY-014, JOB-NOSCAN-001, JOB-STORE-005
// @spec JOB-LOG-001, OBS-JOB-007, OBS-JOB-008, OBS-DATA-007
func (a *attempt) deliver(report *scanning.Report, notScanned *result.Failure) {
	window, cancel := a.window()
	defer cancel()
	cfg := a.w.config

	var key string
	sbom := result.SBOMInput{}
	if report != nil && len(report.SBOM) > 0 {
		sbom = result.SBOMInput{Produced: true, Format: "CycloneDX", SpecVersion: specVersion(report.SBOM), SHA256: digest(report.SBOM)}
		if key = a.storeSBOM(window, report.SBOM); key != "" {
			sbom.Stored = true
		}
	}

	a.enter(logging.StageMerge)
	began := time.Now()
	var res result.Result
	if report != nil {
		res = a.mergeReport(*report, sbom)
	} else {
		res = jobs.NotScanned{
			ScanID: a.c.ScanID, Target: a.c.Target, Versions: a.tools,
			StartedAt: a.sent, CompletedAt: time.Now(), Failure: *notScanned,
		}.Result()
	}
	body, err := json.Marshal(res)
	merged := time.Since(began)
	a.merge = &merged
	if err != nil {
		// Nothing a result holds can fail to encode; a failure here is a defect.
		a.log().InternalError(logging.InternalErrorEvent{
			ErrorCode: logging.ErrorUnknown, Err: err, CorrelationID: a.correlation(), ScanID: a.c.ScanID, Attempt: a.c.Attempt,
		})
		return
	}
	a.stageDone(logging.StageMerge, "", result.StatusSucceeded, merged, "", nil)

	a.enter(logging.StageResultStore)
	began = time.Now()
	var ending jobs.Ending
	send := func(body []byte) written {
		// A large result takes time to send that says nothing about the store.
		limit := cfg.Settings.StoreLimit + time.Duration(len(body)>>20)*time.Second
		return a.write(window, jobs.Done, limit, func(ctx context.Context) error {
			e, err := cfg.Jobs.Deliver(ctx, a.c.Held, body, key)
			if err == nil {
				ending = e
			}
			return err
		})
	}
	outcome := send(body)
	logged := res
	if outcome == tooLarge {
		// What the scan concluded is kept, and what it listed is given up: a job
		// that failed here would tell its callers nothing of an image that was scanned.
		found := res.Findings
		res = jobs.WithoutFindings(res)
		// The log's counts are of the findings found, and the rest is as stored.
		logged = res
		logged.Findings = found
		if body, err = json.Marshal(res); err == nil {
			outcome = send(body)
		}
	}
	stored := time.Since(began)
	switch outcome {
	case applied:
		a.stageDone(logging.StageResultStore, "", result.StatusSucceeded, stored, "", nil)
		if ending.ScanID == "" && !a.endingOf(window, &ending) {
			return
		}
		a.logCompleted(ending, logged)
	case refused, tooLarge:
		a.stageDone(logging.StageResultStore, "", result.StatusFailed, stored, logging.ErrorUnknown, errors.New("the database rejected the result"))
		a.fail(window)
	case gaveUp:
		a.stageDone(logging.StageResultStore, "", result.StatusFailed, stored, logging.ErrorJobStoreUnavailable, errors.New("the job store did not answer"))
		a.storeUnavailable(errors.New("the job store did not answer"))
	}
}

// fail ends a job whose result the database refused.
func (a *attempt) fail(window context.Context) {
	var ending jobs.Ending
	outcome := a.write(window, jobs.Failed, a.w.config.Settings.StoreLimit, func(ctx context.Context) error {
		e, err := a.w.config.Jobs.Fail(ctx, a.c.Held)
		if err == nil {
			ending = e
		}
		return err
	})
	switch outcome {
	case applied:
		if ending.ScanID == "" && !a.endingOf(window, &ending) {
			return
		}
		starter, attached := ending.Logged()
		a.log().ScanFailed(logging.ScanFailedEvent{
			ScanID: a.c.ScanID, Image: a.image(), Started: starter, Attached: attached, Attempt: a.c.Attempt,
			Reason: logging.ReasonResultRefused, Stage: logging.StageResultStore, Total: ending.Total,
		})
	case gaveUp:
		a.storeUnavailable(nil)
	}
}

// endingOf reads what is to be logged of a job whose write took effect but whose
// answer was lost.
func (a *attempt) endingOf(ctx context.Context, into *jobs.Ending) bool {
	for {
		try, cancel := a.try(ctx)
		e, err := a.w.config.Jobs.Ended(try, a.c.ScanID)
		cancel()
		if err == nil {
			*into = e
			return true
		}
		select {
		case <-ctx.Done():
			a.storeUnavailable(err)
			return false
		case <-time.After(a.w.config.RetryEvery):
		}
	}
}

func (a *attempt) logCompleted(ending jobs.Ending, res result.Result) {
	starter, attached := ending.Logged()
	e := logging.ScanCompletedEvent{
		ScanID: a.c.ScanID, Image: a.image(), Started: starter, Attached: attached, Attempt: a.c.Attempt,
		Result: res, Total: ending.Total, QueueWait: a.c.QueueWait,
		Pull: a.pull, Catalog: a.catalog, Merge: a.merge, SBOMStore: a.sbomStore,
	}
	if a.report != nil {
		e.Scanners = a.report.ScannerDurations
	}
	a.log().ScanCompleted(e)
}

// storeSBOM keeps the SBOM, trying again for as long as its limit allows, and
// gives its key, or nothing when it could not be stored.
//
// @spec JOB-ATT-004, JOB-ATT-009, JOB-RETRY-009
func (a *attempt) storeSBOM(window context.Context, sbom []byte) string {
	cfg := a.w.config
	key := fmt.Sprintf("sboms/%s/%d/%s.cdx.json", a.c.ScanID, a.c.Attempt, a.c.Token)
	ctx, cancel := context.WithTimeout(window, cfg.Settings.SBOMLimit)
	defer cancel()
	a.enter(logging.StageSBOMStore)
	began := time.Now()
	var err error
	for {
		if err = cfg.SBOMs.Put(ctx, key, sbom); err == nil || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(cfg.RetryEvery):
		}
	}
	took := time.Since(began)
	a.sbomStore = &took
	if err == nil {
		a.stageDone(logging.StageSBOMStore, "", result.StatusSucceeded, took, "", nil)
		return key
	}
	a.stageDone(logging.StageSBOMStore, "", result.StatusFailed, took, logging.ErrorStorageUnavailable, err)
	a.log().DependencyFailed(logging.DependencyFailedEvent{
		Dependency: logging.DependencyS3, ErrorCode: logging.ErrorStorageUnavailable, Err: err,
		CorrelationID: a.correlation(), ScanID: a.c.ScanID,
	})
	return ""
}

// merge makes the result of a scan.
func (a *attempt) mergeReport(r scanning.Report, sbom result.SBOMInput) result.Result {
	t := a.c.Target
	return result.Merge(result.Input{
		ScanID: a.c.ScanID,
		Image: result.Image{
			RequestedReference: t.Reference, Registry: t.Registry, Repository: t.Repository, Digest: t.Digest, Platform: t.Platform,
		},
		StartedAt: a.started, CompletedAt: time.Now(),
		SnapshotID: a.snapshot.ID, MaxDatabaseAge: a.snapshot.MaxDatabaseAge,
		Failures: r.Failures, Cataloger: r.Cataloger, Configured: r.Configured, Adapters: r.Adapters, SBOM: sbom,
	})
}

func specVersion(sbom []byte) string {
	var doc struct {
		SpecVersion string `json:"specVersion"`
	}
	if json.Unmarshal(sbom, &doc) != nil {
		return ""
	}
	return doc.SpecVersion
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
