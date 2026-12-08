//go:build integration

package scanning

import (
	"os"
	"testing"
)

// The real database is read as expected. These facts about it do not change with
// time: ended releases stay ended, and these ecosystems and products have data.
//
// @spec SCAN-OSS-001, SCAN-OSS-002, SCAN-OSS-003, SCAN-COV-003, SCAN-COV-004
func TestRealGrypeDatabase(t *testing.T) {
	snapshot := os.Getenv("SCAN_TEST_SNAPSHOT")
	if snapshot == "" {
		t.Skip("SCAN_TEST_SNAPSHOT is not set")
	}
	db, err := openGrypeDB(t.Context(), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer db.close()
	checkSupport(t, db, []osCase{
		{"debian", "10", "END_OF_LIFE", "2024-06-30"},
		{"alpine", "3.19.9", "END_OF_LIFE", "2025-11-01"},
		{"ubuntu", "23.04", "END_OF_LIFE", "2024-01-20"},
		{"centos", "7", "END_OF_LIFE", "2024-06-30"},
		{"debian", "99", "UNSUPPORTED", ""},
		{"wolfi", "20230201", "SUPPORTED", ""},
		{"arch", "", "SUPPORTED", ""},
	})
	expectCovered(t, examine(t, db, "debian", "10", nil,
		artifact{typ: "deb", name: "openssl", version: "1"},
		artifact{typ: "npm", name: "lodash", version: "1"},
		artifact{typ: "python", name: "requests", version: "1"},
		artifact{typ: "java-archive", name: "log4j", version: "1"},
		artifact{typ: "go-module", name: "stdlib", version: "1"},
		artifact{typ: "binary", name: "openjdk", version: "21", cpes: []string{"cpe:2.3:a:oracle:openjdk:21:*:*:*:*:*:*:*"}},
		artifact{typ: "binary", name: "nobody", version: "1", cpes: []string{"cpe:2.3:a:zzz-nobody:zzz-nobody:1:*:*:*:*:*:*:*"}},
	), "openssl", "lodash", "requests", "log4j", "stdlib", "openjdk")
}
