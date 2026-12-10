package logging_test

import (
	"testing"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// Database distribution's codes are written as themselves.
//
// @spec DIST-OBS-002
func TestDatabaseDistributionCodes(t *testing.T) {
	for _, code := range []logging.ReasonCode{
		logging.ReasonChecksumMismatch, logging.ReasonSignatureInvalid, logging.ReasonSchemaUnsupported,
		logging.ReasonDatabaseUnreadable, logging.ReasonArchiveUnsafe, logging.ReasonSnapshotNotNewer,
		logging.ReasonDatabaseNotNewer, logging.ReasonSnapshotFromFuture, logging.ReasonKeyUnknown,
		logging.ReasonDatabaseTooOld, logging.ReasonManifestInvalid,
	} {
		log, out := newLogger()
		log.DBSnapshotRejected(logging.DBSnapshotRejectedEvent{SnapshotID: "s", Database: "grype", Reason: code})
		if got := only(t, out)["reason_code"]; got != string(code) || got == "UNKNOWN" {
			t.Errorf("reason %q logged as %v", code, got)
		}
	}
	want := map[logging.ReasonCode]string{
		logging.ReasonChecksumMismatch: "CHECKSUM_MISMATCH", logging.ReasonSignatureInvalid: "SIGNATURE_INVALID",
		logging.ReasonSchemaUnsupported: "SCHEMA_UNSUPPORTED", logging.ReasonDatabaseUnreadable: "DATABASE_UNREADABLE",
		logging.ReasonArchiveUnsafe: "ARCHIVE_UNSAFE", logging.ReasonSnapshotNotNewer: "SNAPSHOT_NOT_NEWER",
		logging.ReasonDatabaseNotNewer: "DATABASE_NOT_NEWER", logging.ReasonSnapshotFromFuture: "SNAPSHOT_FROM_FUTURE",
		logging.ReasonKeyUnknown: "KEY_UNKNOWN", logging.ReasonDatabaseTooOld: "DATABASE_TOO_OLD",
		logging.ReasonManifestInvalid: "MANIFEST_INVALID",
	}
	for code, name := range want {
		if string(code) != name {
			t.Errorf("reason %q is not %s", code, name)
		}
	}
	for _, code := range []logging.ErrorCode{
		logging.ErrorUpstreamUnavailable, logging.ErrorDiskFull, logging.ErrorPublishConflict,
		logging.ErrorSnapshotNotPublished,
	} {
		log, out := newLogger()
		log.DBSyncFailed(logging.DBSyncFailedEvent{Node: "n", ErrorCode: code})
		if got := only(t, out)["error_code"]; got != string(code) || got == "UNKNOWN" {
			t.Errorf("error %q logged as %v", code, got)
		}
	}
}

// A rejection that is not about one database carries no database.
//
// @spec DIST-OBS-001, OBS-DATA-013
func TestRejectionWithoutDatabase(t *testing.T) {
	log, out := newLogger()
	log.DBSnapshotRejected(logging.DBSnapshotRejectedEvent{SnapshotID: "s", Reason: logging.ReasonSignatureInvalid})
	line := only(t, out)
	absent(t, line, "database")
	fields(t, line, []string{"snapshot_id", "reason_code"})
}

// The reasons a worker cannot pin are written as themselves.
//
// @spec DIST-OBS-005, OBS-DATA-012
func TestWorkerNotReadyReasons(t *testing.T) {
	for code, want := range map[logging.ReasonCode]string{
		logging.ReasonNoSnapshot: "NO_SNAPSHOT", logging.ReasonUnsupportedSchema: "UNSUPPORTED_SCHEMA",
		logging.ReasonContended: "CONTENDED", "OTHER": "UNKNOWN",
	} {
		log, out := newLogger()
		log.WorkerNotReady(logging.WorkerNotReadyEvent{Node: "n", Reason: code})
		if got := only(t, out)["reason_code"]; got != want {
			t.Errorf("reason %q logged as %v, want %s", code, got, want)
		}
	}
}

// A snapshot held too long says how many minutes.
//
// @spec DIST-OBS-003, OBS-DATA-011
func TestHeldSnapshot(t *testing.T) {
	log, out := newLogger()
	log.DBSnapshotHeld(logging.DBSnapshotHeldEvent{SnapshotID: "20261209T081500Z-3f9a1c2b", Node: "node-1", HeldMinutes: 42})
	line := only(t, out)
	want(t, line, map[string]any{"event": "db.snapshot.held", "level": "warn", "snapshot_id": "20261209T081500Z-3f9a1c2b", "node": "node-1", "held_minutes": float64(42)})
}
