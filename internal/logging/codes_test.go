package logging_test

import (
	"testing"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// The job lifecycle's codes are written as themselves. A job that runs out of
// attempts or time ends with a result, so no reason code says either.
//
// @spec OBS-SAFE-003
func TestJobLifecycleCodes(t *testing.T) {
	for code, want := range map[logging.ReasonCode]string{
		logging.ReasonLeaseExpired:       "LEASE_EXPIRED",
		logging.ReasonPullFailed:         "PULL_FAILED",
		logging.ReasonWorkerNotReady:     "WORKER_NOT_READY",
		logging.ReasonResultRefused:      "RESULT_REFUSED",
		logging.ReasonNoScratchSpace:     "NO_SCRATCH_SPACE",
		logging.ReasonScratchUnusable:    "SCRATCH_UNUSABLE",
		logging.ReasonScanFault:          "SCAN_FAULT",
		logging.ReasonQueueFull:          "QUEUE_FULL",
		logging.ReasonCallerLimitReached: "CALLER_LIMIT_REACHED",
		"RETRIES_EXHAUSTED":              "UNKNOWN",
		"EXPIRED":                        "UNKNOWN",
	} {
		log, out := newLogger()
		log.ScanRequeued(logging.ScanRequeuedEvent{Reason: code})
		if got := only(t, out)["reason_code"]; got != want {
			t.Errorf("reason %q logged as %v, want %s", code, got, want)
		}
	}
	for code, want := range map[logging.ErrorCode]string{
		logging.ErrorStorageUnavailable:  "STORAGE_UNAVAILABLE",
		logging.ErrorJobStoreUnavailable: "JOB_STORE_UNAVAILABLE",
		logging.ErrorSchemaBehind:        "SCHEMA_BEHIND",
		logging.ErrorSchemaAhead:         "SCHEMA_AHEAD",
		logging.ErrorScratchNotRemoved:   "SCRATCH_NOT_REMOVED",
	} {
		log, out := newLogger()
		log.InternalError(logging.InternalErrorEvent{ErrorCode: code})
		if got := only(t, out)["error_code"]; got != want {
			t.Errorf("error %q logged as %v, want %s", code, got, want)
		}
	}
}

// The scan API's codes are written as themselves.
//
// @spec API-LOG-001, API-LOG-002, API-LOG-003
func TestScanAPICodes(t *testing.T) {
	for _, code := range []logging.ReasonCode{
		logging.ReasonTokenMissing, logging.ReasonTokenInvalid, logging.ReasonTokenExpired, logging.ReasonNotAuthorized,
		logging.ReasonPlatformRequired, logging.ReasonPlatformUnavailable, logging.ReasonImageNotFound, logging.ReasonRegistryUnavailable,
	} {
		log, out := newLogger()
		log.ScanRejected(logging.ScanRejectedEvent{Reason: code})
		if got := only(t, out)["reason_code"]; got != string(code) {
			t.Errorf("reason %q logged as %v", code, got)
		}
	}
}
