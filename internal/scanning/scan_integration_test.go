//go:build integration

package scanning

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/confine"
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
	scanner := realScanner(t)
	now := time.Now()
	got := scanner.Scan(t.Context(), Request{
		ScanID: "123e4567-e89b-12d3-a456-426614174000", CorrelationID: "c", Attempt: 1,
		Layout: smallImage(t), Snapshot: snapshot, Scratch: t.TempDir(), StartedAt: now,
	})
	if got.WorkerFault {
		t.Error("a healthy scan reported a worker fault")
	}
	merged := result.Merge(result.Input{
		ScanID: "123e4567-e89b-12d3-a456-426614174000", StartedAt: now, CompletedAt: time.Now(), SnapshotID: "s",
		MaxDatabaseAge: 365 * 24 * time.Hour, Cataloger: got.Cataloger, Configured: got.Configured, Adapters: got.Adapters,
		Failures: got.Failures,
		SBOM:     result.SBOMInput{Produced: got.SBOM != nil, Stored: true},
	})
	if merged.Completeness.Status != result.Complete || merged.Outcome != result.OutcomeVulnerable {
		t.Errorf("%s %s %+v\n%+v", merged.Completeness.Status, merged.Outcome, merged.Completeness.Gaps, got.Adapters)
	}
}

func realScanner(t *testing.T) *Scanner {
	t.Helper()
	limits := Limits{Time: 5 * time.Minute, OutputBytes: 256 << 20}
	scanner, err := New(Config{
		Syft: pinned(t, "syft"), Grype: pinned(t, "grype"), Trivy: pinned(t, "trivy"),
		CatalogLimits: limits, GrypeLimits: limits, TrivyLimits: limits,
		Log:      logging.New(logging.Config{Out: io.Discard, Service: logging.ServiceWorker}),
		Confiner: realConfiner(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	return scanner
}

// realConfiner confines the real tools as a worker does, so that these tests
// show the tools working within their confinement. Only Linux can confine; on a
// developer's machine of another kind the tools run as they are.
//
// @spec SCAN-CONF-001, SCAN-CONF-002
func realConfiner(t *testing.T) Confiner {
	t.Helper()
	if runtime.GOOS != "linux" {
		return unconfined{}
	}
	launcher, err := confine.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := launcher.Check(); err != nil {
		t.Fatalf("the real tools cannot be confined here: %v", err)
	}
	return launcher
}

// Real Grype given a damaged database simply fails, and the scan still says that
// the fault was the worker's.
//
// @spec SCAN-ORDER-006
func TestRealGrypeOnADamagedDatabase(t *testing.T) {
	snapshot := os.Getenv("SCAN_TEST_SNAPSHOT")
	if snapshot == "" {
		t.Skip("SCAN_TEST_SNAPSHOT is not set")
	}
	damaged := t.TempDir()
	trivy, err := filepath.Abs(filepath.Join(snapshot, "trivy"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(trivy, filepath.Join(damaged, "trivy")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(damaged, "grype", "6"), 0o700); err != nil {
		t.Fatal(err)
	}
	about, err := os.ReadFile(filepath.Join(snapshot, "grype", "6", "import.json"))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(snapshot, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(damaged, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{
		"import.json": about, "vulnerability.db": []byte(strings.Repeat("damaged ", 4096)),
	} {
		if err := os.WriteFile(filepath.Join(damaged, "grype", "6", name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := realScanner(t).Scan(t.Context(), Request{
		ScanID: "123e4567-e89b-12d3-a456-426614174000", CorrelationID: "c", Attempt: 1,
		Layout: smallImage(t), Snapshot: damaged, Scratch: t.TempDir(), StartedAt: time.Now(),
	})
	if got.Adapters[0].Status != result.StatusFailed || !got.WorkerFault {
		t.Errorf("worker fault = %v, grype %+v", got.WorkerFault, got.Adapters[0])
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
