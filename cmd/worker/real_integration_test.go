//go:build integration

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
	"github.com/tgrecojr/whalewatch/internal/s3store"
	"github.com/tgrecojr/whalewatch/internal/snapshot"
)

// nodeSnapshot makes a node's snapshot directory whose one snapshot holds the real
// databases in source, and returns the directory.
func nodeSnapshot(t *testing.T, source string) string {
	t.Helper()
	dir := t.TempDir()
	id := "real-1"
	path := filepath.Join(dir, id)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, entry := range []string{"grype", "trivy"} {
		if err := os.Symlink(filepath.Join(source, entry), filepath.Join(path, entry)); err != nil {
			t.Fatal(err)
		}
	}
	type database struct {
		Name   string    `json:"name"`
		Built  time.Time `json:"built"`
		Schema string    `json:"schema"`
	}
	var manifest struct {
		Databases []database `json:"databases"`
	}
	for _, name := range snapshot.Names() {
		info, err := snapshot.VerifyDatabase(context.Background(), name, source)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		manifest.Databases = append(manifest.Databases, database{Name: name, Built: info.Built, Schema: info.Schema})
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"manifest.json": data, ".verified": nil, ".lock": nil} {
		if err := os.WriteFile(filepath.Join(path, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(id, filepath.Join(dir, "current")); err != nil {
		t.Fatal(err)
	}
	return dir
}

// realTool returns the path and SHA-256 of a tool found on PATH.
func realTool(t *testing.T, name string) (path, sum string) {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("%s is not on PATH: %v", name, err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(body)
	return path, hex.EncodeToString(h[:])
}

// A worker pulls an image from a registry, scans it with the real Syft, Grype,
// and Trivy over the real databases, stores its SBOM in S3, and delivers a result
// that is complete and vulnerable, with an SBOM link that downloads.
//
// @spec JOB-PROC-004, SCAN-ORDER-004, RESULT-OUT-005, OBS-CORR-010, OBS-SAFE-001, OBS-SAFE-002
// @spec SCAN-CONF-001
func TestARealScanIsPulledScannedStoredAndDelivered(t *testing.T) {
	source := os.Getenv("SCAN_TEST_SNAPSHOT")
	if source == "" {
		t.Skip("SCAN_TEST_SNAPSHOT is not set")
	}
	r := newRig(t)
	r.image = newImageWith(t, map[string]string{
		"etc/os-release":     "ID=debian\nVERSION_ID=\"12\"\n",
		"etc/debian_version": "12.0\n",
		"var/lib/dpkg/status": "Package: openssl\nStatus: install ok installed\n" +
			"Architecture: amd64\nVersion: 1.1.0-1\n\n",
	})
	r.env["WHALEWATCH_SNAPSHOT_DIR"] = nodeSnapshot(t, source)
	if runtime.GOOS == "linux" {
		// The worker's own launcher confines the real tools.
		r.confiner = nil
	}
	for _, name := range []string{"syft", "grype", "trivy"} {
		path, sum := realTool(t, name)
		upper := strings.ToUpper(name)
		r.env["WHALEWATCH_"+upper+"_PATH"] = path
		r.env["WHALEWATCH_"+upper+"_SHA256"] = sum
	}
	p := r.start(t, r.env)
	p.waitProbe(t, "/readyz", 200)
	scanID := r.submit(t)

	var job jobs.Job
	for range 3000 {
		var err error
		if job, err = r.store.Get(context.Background(), scanID); err != nil {
			t.Fatal(err)
		}
		if job.State == jobs.Done {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if job.State != jobs.Done {
		t.Fatalf("the job is %s\n%s", job.State, p.log.Text())
	}
	var doc struct {
		ScanID       string `json:"scan_id"`
		Outcome      string `json:"outcome"`
		Completeness struct {
			Status string `json:"status"`
			Gaps   []any  `json:"gaps"`
		} `json:"completeness"`
		FindingCount int `json:"finding_count"`
	}
	if err := json.Unmarshal(job.Result, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.ScanID != scanID || doc.Outcome != "VULNERABLE" || doc.Completeness.Status != "COMPLETE" || doc.FindingCount == 0 {
		t.Errorf("result %+v\nlog: %s", doc, p.log.Text())
	}

	// The SBOM the worker stored downloads through a link made as the API makes one.
	if job.SBOMKey == "" {
		t.Fatal("no SBOM was stored")
	}
	conn, err := s3store.Connect(context.Background(), s3store.Options{Endpoint: r.env["WHALEWATCH_S3_ENDPOINT"]})
	if err != nil {
		t.Fatal(err)
	}
	location, err := s3store.ParseLocation(s3store.SBOMStoreVariable, r.env["WHALEWATCH_SBOM_STORE"])
	if err != nil {
		t.Fatal(err)
	}
	link, err := conn.SBOMs(location).Link(context.Background(), job.SBOMKey, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(link) //nolint:gosec,noctx // the test's own S3 server
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck // a test
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "openssl") {
		t.Errorf("the SBOM link answered %d with %d bytes (%v)", resp.StatusCode, len(body), err)
	}

	// The attempt's last log lines come after the job is done, so the process is stopped first.
	if code := p.stop(t); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	for _, secret := range []string{"openssl", "X-Amz-Signature", r.env["WHALEWATCH_DATABASE_URL"]} {
		if strings.Contains(p.log.Text(), secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}
