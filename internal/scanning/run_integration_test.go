//go:build integration

package scanning

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// smallImage writes an OCI layout holding Debian release files and one package.
func smallImage(t *testing.T) string {
	t.Helper()
	return completeImage(t, map[string]string{
		"etc/os-release":     "ID=debian\nVERSION_ID=\"12\"\n",
		"etc/debian_version": "12.0\n", // what Trivy identifies Debian by
		"var/lib/dpkg/status": "Package: openssl\nStatus: install ok installed\n" +
			"Architecture: amd64\nVersion: 1.1.0-1\n\n",
	})
}

// completeImage writes a one-layer OCI layout that the real tools accept.
func completeImage(t *testing.T, files map[string]string) string {
	t.Helper()
	var layer bytes.Buffer
	archive := tar.NewWriter(&layer)
	for name, content := range files {
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, path), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	blob := func(mediaType string, data []byte) map[string]any {
		sum := sha256.Sum256(data)
		write(filepath.Join("blobs", "sha256", hex.EncodeToString(sum[:])), data)
		return map[string]any{
			"mediaType": "application/vnd.oci.image." + mediaType,
			"digest":    "sha256:" + hex.EncodeToString(sum[:]),
			"size":      len(data),
		}
	}
	document := func(v any) []byte {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	layerBlob := blob("layer.v1.tar", layer.Bytes())
	config := blob("config.v1+json", document(map[string]any{
		"architecture": "amd64", "os": "linux", "config": map[string]any{},
		"rootfs": map[string]any{"type": "layers", "diff_ids": []any{layerBlob["digest"]}},
	}))
	manifest := blob("manifest.v1+json", document(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": config, "layers": []any{layerBlob},
	}))
	manifest["platform"] = map[string]any{"architecture": "amd64", "os": "linux"}
	write("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	write("index.json", document(map[string]any{"schemaVersion": 2, "manifests": []any{manifest}}))
	return dir
}

var generous = Limits{Time: 5 * time.Minute, OutputBytes: 256 << 20}

func mustRun(t *testing.T, name string, f format, build func(workspace) (command, error)) string {
	t.Helper()
	cmd, err := build(mustWorkspace(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	if got := execute(t.Context(), cmd, f, generous); got != causeNone {
		t.Fatalf("%s: %s", name, details[got])
	}
	return cmd.output
}

// The real tools complete in the environment built for them, and write documents
// this build accepts. SCAN_TEST_SNAPSHOT names a snapshot directory; without it
// only Syft runs.
//
// @spec SCAN-RUN-005, SCAN-JUDGE-001
func TestRealToolsComplete(t *testing.T) {
	syft := realTool(t, "syft")
	image := smallImage(t)

	catalog := mustRun(t, "syft", formatSyft, func(ws workspace) (command, error) {
		return syftScan(syft, ws, image)
	})
	mustRun(t, "syft convert", formatCycloneDX, func(ws workspace) (command, error) {
		return syftConvert(syft, ws, catalog)
	})

	snapshot := os.Getenv("SCAN_TEST_SNAPSHOT")
	if snapshot == "" {
		t.Skip("SCAN_TEST_SNAPSHOT is not set: Grype and Trivy were not run")
	}
	grype := realTool(t, "grype")
	mustRun(t, "grype", formatGrype, func(ws workspace) (command, error) {
		return grypeScan(grype, ws, catalog, snapshot)
	})
	trivy := realTool(t, "trivy")
	mustRun(t, "trivy", formatTrivy, func(ws workspace) (command, error) {
		return trivyScan(trivy, ws, image, snapshot)
	})
}
