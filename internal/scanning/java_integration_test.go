//go:build integration

package scanning

import (
	"os"
	"testing"
)

// The real Java database is read as expected. The digest is that of the published
// spring-beans 5.3.17 jar, which names no group of its own.
//
// @spec SCAN-JAVA-001
func TestRealJavaDatabase(t *testing.T) {
	snapshot := os.Getenv("SCAN_TEST_SNAPSHOT")
	if snapshot == "" {
		t.Skip("SCAN_TEST_SNAPSHOT is not set")
	}
	got := identify(t, snapshot, javaDocument(
		javaArtifact("a", "java-archive", digestOf("3d9c415cb47c96a81b1267665f513e4676af53b4"))))
	if got.databaseError != nil {
		t.Fatal(got.databaseError)
	}
	if a := artifactsOf(t, got.sbom)["a"]; a.PURL != "pkg:maven/org.springframework/spring-beans@5.3.17" {
		t.Errorf("got %+v", a)
	}
}
