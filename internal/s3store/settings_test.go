package s3store

import (
	"os"
	"strings"
	"testing"
)

// @spec STORE-CFG-001, STORE-CFG-002
func TestParseLocation(t *testing.T) {
	good := map[string]Location{
		"s3://bkt":       {Bucket: "bkt"},
		"s3://bkt/p":     {Bucket: "bkt", Prefix: "p"},
		"s3://bkt/a/b/c": {Bucket: "bkt", Prefix: "a/b/c"},
	}
	for in, want := range good {
		got, err := ParseLocation("WHALEWATCH_SBOM_STORE", in)
		if err != nil || got != want {
			t.Errorf("%q: %+v %v", in, got, err)
		}
	}
	bad := []string{
		"", "bkt", "http://bkt", "s3://", "s3:///p", "s3://bkt/", "s3://bkt/p/",
		"s3://bkt?x=1", "s3://bkt#f", "s3://bkt//p", "s3://bkt/a//b", "s3://user:hunter2@bkt/p",
		"s3://bkt/p?x=1", "S3://bkt", "s3://bkt/ p",
	}
	for _, in := range bad {
		_, err := ParseLocation("WHALEWATCH_SBOM_STORE", in)
		if err == nil {
			t.Errorf("%q accepted", in)
			continue
		}
		if !strings.Contains(err.Error(), "WHALEWATCH_SBOM_STORE") {
			t.Errorf("%q: error does not name the variable: %v", in, err)
		}
		if len(in) > len("s3://") && strings.Contains(err.Error(), in) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: error holds the value: %v", in, err)
		}
	}
}

// @spec STORE-CFG-005
func TestParseEndpoint(t *testing.T) {
	good := []string{
		"", "https://s3.example.com", "https://s3.example.com:9000",
		"http://127.0.0.1:9000", "http://localhost:9000", "http://[::1]:9000", "http://127.1.2.3",
	}
	for _, in := range good {
		if got, err := ParseEndpoint(in); err != nil || got != in {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	bad := []string{
		"http://example.com", "http://10.0.0.5:9000", "ftp://x", "https://", "s3.example.com",
		"https://user:hunter2@example.com", "https://example.com/path", "https://example.com?x=1",
	}
	for _, in := range bad {
		_, err := ParseEndpoint(in)
		if err == nil {
			t.Errorf("%q accepted", in)
			continue
		}
		if !strings.Contains(err.Error(), "WHALEWATCH_S3_ENDPOINT") || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), in) {
			t.Errorf("%q: error %v", in, err)
		}
	}
}

// @spec STORE-CFG-004
func TestAnEndpointIsAddressedByPath(t *testing.T) {
	f := newFakeS3(t)
	c := fakeConn(t, f, Options{})
	if _, err := c.Snapshots(Location{Bucket: "bkt", Prefix: "pre"}).Head(t.Context(), "k"); err == nil {
		t.Fatal("found an object")
	}
	reqs := f.Requests()
	if len(reqs) == 0 || !strings.HasPrefix(reqs[0], "HEAD /bkt/pre/k") {
		t.Fatalf("requests %v", reqs)
	}
}

// @spec STORE-CFG-006
func TestNoSettingSkipsCertificateChecks(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "_test.go") || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		b, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "InsecureSkipVerify") {
			t.Errorf("%s skips certificate verification", e.Name())
		}
	}
}
