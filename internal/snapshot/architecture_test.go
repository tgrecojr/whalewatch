package snapshot_test

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const module = "github.com/tgrecojr/whalewatch/"

// deps lists everything a package imports, directly or not.
func deps(t *testing.T, pkg string) []string {
	t.Helper()
	gomod, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", module+pkg)
	cmd.Dir = filepath.Dir(strings.TrimSpace(string(gomod)))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %s: %v", pkg, err)
	}
	return strings.Fields(string(out))
}

func mustNotImport(t *testing.T, pkg string, forbidden ...string) {
	t.Helper()
	got := deps(t, pkg)
	for _, f := range forbidden {
		if slices.Contains(got, f) || slices.Contains(got, module+f) {
			t.Errorf("%s imports %s", pkg, f)
		}
	}
}

func mustNotImportPrefix(t *testing.T, pkg, prefix string) {
	t.Helper()
	for _, d := range deps(t, pkg) {
		if strings.HasPrefix(d, prefix) {
			t.Errorf("%s imports %s", pkg, d)
		}
	}
}

// What a worker takes from database distribution carries no signature, key, or store
// code, and the node sync carries nothing that fetches from publishers or writes the
// store.
//
// @spec DIST-SEC-001, DIST-SEC-002, DIST-SEC-003
func TestWhoCanDoWhat(t *testing.T) {
	mustNotImport(t, "internal/snapshot/pin", "crypto/ed25519", "internal/snapshot", "internal/snapshot/updater", "net/http", "database/sql")
	mustNotImport(t, "internal/snapshot", "internal/snapshot/updater")
	mustNotImportPrefix(t, "internal/snapshot", "github.com/aws/")
	mustNotImport(t, "internal/worker", "internal/snapshot", "internal/snapshot/updater")
	mustNotImport(t, "internal/scanning", "internal/snapshot", "internal/snapshot/updater")
}
