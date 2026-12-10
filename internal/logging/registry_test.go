package logging_test

import (
	"context"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// @spec REG-OBS-001, OBS-SAFE-003
func TestThePullStageKeepsTheRegistryErrorCodes(t *testing.T) {
	for _, code := range []string{
		"IMAGE_NOT_FOUND", "REGISTRY_REFUSED", "IMAGE_LIMIT_EXCEEDED", "IMAGE_FORMAT_UNSUPPORTED",
		"REGISTRY_CONTENT_INVALID", "REGISTRY_UNAVAILABLE", "INTERNAL_ERROR",
	} {
		t.Run(code, func(t *testing.T) {
			log, out := newLogger()
			log.StageCompleted(logging.StageCompletedEvent{
				CorrelationID: "c", ScanID: scanID, Attempt: 1, Stage: logging.StagePull, Status: result.StatusFailed,
				Duration: time.Second, ErrorCode: logging.ErrorCode(code), Err: context.DeadlineExceeded,
			})
			want(t, only(t, out), map[string]any{"error_code": code})
		})
	}
}

// @spec REG-OBS-002
func TestAFailedRegistryIsADependencyThatNamesItsHost(t *testing.T) {
	log, out := newLogger()
	log.DependencyFailed(logging.DependencyFailedEvent{
		Dependency: logging.Dependency("registry"), Host: "ghcr.io", ErrorCode: logging.ErrorCode("REGISTRY_UNAVAILABLE"),
		Err: context.DeadlineExceeded, CorrelationID: "c", ScanID: scanID,
	})
	line := only(t, out)
	want(t, line, map[string]any{"dependency": "registry", "host": "ghcr.io", "error_code": "REGISTRY_UNAVAILABLE"})
}

// @spec REG-OBS-003, OBS-DATA-016
func TestAMissingOrRefusedImageIsAWarningWithTheHostAndStatus(t *testing.T) {
	log, out := newLogger()
	log.RegistryRejected(logging.RegistryRejectedEvent{Host: "ghcr.io", Status: 404, CorrelationID: "c", ScanID: scanID})
	line := only(t, out)
	fields(t, line, []string{"correlation_id", "scan_id", "host", "status_code"})
	want(t, line, map[string]any{"event": "registry.rejected", "level": "warn", "host": "ghcr.io", "status_code": 404})
}

// @spec REG-OBS-005
func TestAnImageThatCannotBeScannedIsRejectedWithItsOwnReasons(t *testing.T) {
	for _, reason := range []string{"IMAGE_UNSUPPORTED", "IMAGE_LIMIT_EXCEEDED"} {
		log, out := newLogger()
		log.ScanRejected(logging.ScanRejectedEvent{Reason: logging.ReasonCode(reason)})
		want(t, only(t, out), map[string]any{"reason_code": reason})
	}
}
