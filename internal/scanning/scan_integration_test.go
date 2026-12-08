//go:build integration

package scanning

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// A whole scan with the real tools gives reports the merger finds complete.
//
// @spec SCAN-ORDER-004, SCAN-RUN-011
func TestRealScan(t *testing.T) {
	snapshot := os.Getenv("SCAN_TEST_SNAPSHOT")
	if snapshot == "" {
		t.Skip("SCAN_TEST_SNAPSHOT is not set")
	}
	limits := Limits{Time: 5 * time.Minute, OutputBytes: 256 << 20}
	scanner, err := New(Config{
		Syft: pinned(t, "syft"), Grype: pinned(t, "grype"), Trivy: pinned(t, "trivy"),
		CatalogLimits: limits, GrypeLimits: limits, TrivyLimits: limits,
		Log: logging.New(logging.Config{Out: io.Discard, Service: logging.ServiceWorker}),
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	got := scanner.Scan(t.Context(), Request{
		ScanID: "123e4567-e89b-12d3-a456-426614174000", CorrelationID: "c", Attempt: 1,
		Layout: smallImage(t), Snapshot: snapshot, Scratch: t.TempDir(), StartedAt: now,
	})
	merged := result.Merge(result.Input{
		ScanID: "123e4567-e89b-12d3-a456-426614174000", StartedAt: now, CompletedAt: time.Now(), SnapshotID: "s",
		MaxDatabaseAge: 365 * 24 * time.Hour, Cataloger: got.Cataloger, Adapters: got.Adapters, Failures: got.Failures,
		SBOM: result.SBOMInput{Produced: got.SBOM != nil, Stored: true},
	})
	if merged.Completeness.Status != result.Complete || merged.Outcome != result.OutcomeVulnerable {
		t.Errorf("%s %s %+v\n%+v", merged.Completeness.Status, merged.Outcome, merged.Completeness.Gaps, got.Adapters)
	}
}

// pinned is an installed tool with the digest a worker would be configured with.
func pinned(t *testing.T, name string) Tool {
	t.Helper()
	tool := realTool(t, name)
	data, err := os.ReadFile(tool.Path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	tool.SHA256 = hex.EncodeToString(sum[:])
	return tool
}
