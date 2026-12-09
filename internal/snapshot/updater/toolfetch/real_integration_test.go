//go:build integration

package toolfetch_test

import (
	"context"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/snapshot/updater/toolfetch"
)

// The real tools report versions that can be recorded in a manifest. (Their
// downloads are made by the same fetcher in scripts/fetch-databases, which
// scripts/integration-test.sh runs before the scanning tests.)
//
// @spec DIST-TEST-007, DIST-UPD-026
func TestTheRealToolsReportTheirVersions(t *testing.T) {
	tools, err := toolfetch.New(toolfetch.Config{Scratch: t.TempDir()}).Versions(context.Background())
	if err != nil || tools.Grype == "" || tools.Trivy == "" {
		t.Fatalf("versions %+v, %v", tools, err)
	}
	t.Logf("grype %s, trivy %s", tools.Grype, tools.Trivy)
}
