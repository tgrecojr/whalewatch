package result_test

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/result"
)

var start = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

const (
	appPath   = "/app/lib/requests-2.31.0.dist-info/METADATA"
	otherPath = "/opt/other/requests-2.31.0.dist-info/METADATA"
)

func deb(name, version string) result.Package {
	return result.Package{Type: "deb", Name: name, Version: version, Arch: "amd64"}
}

func lib(typ, name, version, path string) result.Package {
	return result.Package{Type: typ, Name: name, Version: version,
		Locations: []result.Location{{Path: path, LayerDigest: "sha256:layer"}}}
}

func covered(pkgs ...result.Package) []result.ExaminedPackage {
	out := make([]result.ExaminedPackage, 0, len(pkgs))
	for _, p := range pkgs {
		out = append(out, result.ExaminedPackage{Package: p, Covered: true})
	}
	return out
}

// clean is a scan in which everything succeeded and nothing was found.
func clean() result.Input {
	openssl := deb("openssl", "3.5.0-1")
	fresh := start.Add(-6 * time.Hour)
	return result.Input{
		ScanID: "scan-1",
		Image: result.Image{
			RequestedReference: "registry.example.com/team/app:1.0",
			Registry:           "registry.example.com",
			Repository:         "team/app",
			Digest:             "sha256:image",
			Platform:           "linux/amd64",
		},
		StartedAt:      start,
		CompletedAt:    start.Add(time.Minute),
		SnapshotID:     "snap-1",
		MaxDatabaseAge: 48 * time.Hour,
		Cataloger: result.CatalogerReport{
			Status:   result.StatusSucceeded,
			Version:  "1.57.2",
			Packages: []result.Package{openssl},
			OS: result.CatalogerOS{Family: "debian", Release: "13",
				HasReleaseFile: true, HasPackageDB: true, PackageDBReadable: true},
		},
		Configured: []string{"grype", "trivy"},
		Adapters: []result.AdapterReport{
			{
				Scanner: "grype", Version: "0.122.1", Status: result.StatusSucceeded,
				ClaimsCoverage: true,
				Databases:      []result.Database{{Name: "grype", BuiltAt: fresh}},
				OS:             result.AdapterOS{Family: "debian", Release: "13", Support: result.SupportSupported},
				Packages:       covered(openssl),
			},
			{
				Scanner: "trivy", Version: "0.77.0", Status: result.StatusSucceeded,
				Databases: []result.Database{{Name: "trivy", BuiltAt: fresh}, {Name: "trivy-java", BuiltAt: fresh}},
				OS:        result.AdapterOS{Family: "debian", Release: "13", Support: result.SupportUnknown},
				Packages:  []result.ExaminedPackage{{Package: openssl}},
			},
		},
		SBOM: result.SBOMInput{
			Produced: true, Stored: true, Format: "CycloneDX", SpecVersion: "1.6",
			SHA256: "abc123", URL: "https://sbom.example.com/scan-1", URLExpiresAt: start.Add(time.Hour),
		},
	}
}

// withPackages replaces the cataloged packages, all covered by Grype.
func withPackages(in *result.Input, pkgs ...result.Package) {
	in.Cataloger.Packages = pkgs
	in.Adapters[0].Packages = covered(pkgs...)
}

func grype(in *result.Input) *result.AdapterReport { return &in.Adapters[0] }
func trivy(in *result.Input) *result.AdapterReport { return &in.Adapters[1] }

func raw(id string, pkg result.Package) result.RawFinding {
	return result.RawFinding{
		ReportedID: id, Package: pkg, Severity: "High", FixState: result.FixUnknown, FixReported: "unknown",
		Title: "title " + id, URL: "https://example.com/" + id, KEV: result.KEVNotConsulted,
	}
}

func fail(a *result.AdapterReport, status result.Status) {
	a.Status, a.Detail = status, "boom"
	a.Findings, a.Packages = nil, nil
	a.OS = result.AdapterOS{}
}

func codes(r result.Result) []result.GapCode {
	out := []result.GapCode{}
	for _, g := range r.Completeness.Gaps {
		out = append(out, g.Code)
	}
	slices.Sort(out)
	return out
}

// wantGaps asserts the exact set of gap codes and the matching completeness status.
func wantGaps(t *testing.T, r result.Result, want ...result.GapCode) {
	t.Helper()
	slices.Sort(want)
	if got := codes(r); !slices.Equal(got, want) {
		t.Errorf("gap codes = %v, want %v", got, want)
	}
	status := result.Complete
	if len(want) > 0 {
		status = result.Incomplete
	}
	if r.Completeness.Status != status {
		t.Errorf("completeness = %q, want %q", r.Completeness.Status, status)
	}
}

func gap(t *testing.T, r result.Result, code result.GapCode) result.Gap {
	t.Helper()
	for _, g := range r.Completeness.Gaps {
		if g.Code == code {
			return g
		}
	}
	t.Fatalf("no %s gap in %v", code, codes(r))
	return result.Gap{}
}

func findings(t *testing.T, r result.Result, n int) []result.Finding {
	t.Helper()
	if len(r.Findings) != n {
		t.Fatalf("got %d findings, want %d: %s", len(r.Findings), n, dump(t, r.Findings))
	}
	return r.Findings
}

func vulnIDs(r result.Result) []string {
	out := []string{}
	for _, f := range r.Findings {
		if f.Vulnerability != nil {
			out = append(out, f.Vulnerability.ID)
		}
	}
	return out
}

func dump(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

// object returns the JSON form of a value as a map.
func object(t *testing.T, v any) map[string]any {
	t.Helper()
	m := map[string]any{}
	if err := json.Unmarshal([]byte(dump(t, v)), &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return m
}
