//go:build integration

package scanning

import (
	"io"
	"maps"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// installedFiles hold one OS package, one installed npm package, an
// application's own package.json, and lockfiles and build manifests naming
// software that is not there.
var installedFiles = map[string]string{
	"etc/os-release":     "ID=debian\nVERSION_ID=\"12\"\n",
	"etc/debian_version": "12.0\n",
	"var/lib/dpkg/status": "Package: openssl\nStatus: install ok installed\n" +
		"Architecture: amd64\nVersion: 1.1.0-1\n\n",

	"app/node_modules/installed/package.json": `{"name": "installed", "version": "1.0.0"}`,

	"app/package.json": `{"name": "the-app", "dependencies": {"lodash": "4.17.0"}}`,
	"app/package-lock.json": `{"name": "the-app", "lockfileVersion": 3, "packages": {
		"": {"name": "the-app"}, "node_modules/lodash": {"version": "4.17.0"}}}`,
	"app/yarn.lock":        "# yarn lockfile v1\n\nminimist@1.0.0:\n  version \"1.0.0\"\n",
	"app/pnpm-lock.yaml":   "lockfileVersion: '9.0'\npackages:\n  axios@0.19.0:\n    resolution: {integrity: sha512-x}\n",
	"app/requirements.txt": "django==1.11.0\n",
	"app/poetry.lock":      "[[package]]\nname = \"flask\"\nversion = \"0.12\"\n",
	"app/Pipfile.lock":     `{"default": {"requests": {"version": "==2.19.0"}}}`,
	"app/Gemfile.lock":     "GEM\n  specs:\n    rails (4.0.0)\n\nDEPENDENCIES\n  rails\n",
	"app/go.mod":           "module example.test/app\n\nrequire golang.org/x/text v0.3.0\n",
	"app/Cargo.lock":       "[[package]]\nname = \"openssl-sys\"\nversion = \"0.9.0\"\n",
	"app/composer.lock":    `{"packages": [{"name": "monolog/monolog", "version": "1.0.0"}]}`,
	"app/pom.xml": `<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version><dependencies>` +
		`<dependency><groupId>log4j</groupId><artifactId>log4j</artifactId><version>1.2.17</version></dependency>` +
		`</dependencies></project>`,
	"app/app.csproj":       `<Project><ItemGroup><PackageReference Include="log4net" Version="2.0.0" /></ItemGroup></Project>`,
	"app/go.sum":           "golang.org/x/net v0.1.0 h1:x=\n",
	"app/uv.lock":          "version = 1\n[[package]]\nname = \"pyyaml\"\nversion = \"5.1\"\n",
	"app/setup.py":         "from setuptools import setup\nsetup(install_requires=['jinja2==2.0'])\n",
	"app/Cargo.toml":       "[dependencies]\nsmallvec = \"=0.6.0\"\n",
	"app/Gemfile":          "gem 'nokogiri', '1.8.0'\n",
	"app/pubspec.lock":     "packages:\n  http:\n    dependency: direct\n    version: \"0.13.0\"\n",
	"app/mix.lock":         "%{\n  \"plug\": {:hex, :plug, \"1.0.0\", \"x\", [:mix], [], \"hexpm\", \"y\"},\n}\n",
	"app/rebar.lock":       "[{<<\"cowboy\">>,{pkg,<<\"cowboy\">>,<<\"1.0.0\">>},0}].\n",
	"app/Podfile.lock":     "PODS:\n  - AFNetworking (2.0.0)\n\nDEPENDENCIES:\n  - AFNetworking\n",
	"app/conan.lock":       `{"version": "0.5", "requires": ["zlib/1.2.8"]}`,
	"app/gradle.lockfile":  "commons-collections:commons-collections:3.2.1=runtimeClasspath\n",
	"app/Package.resolved": `{"pins": [{"identity": "swift-nio", "kind": "remoteSourceControl", "location": "https://example.test/swift-nio", "state": {"version": "2.0.0"}}], "version": 2}`,
	"app/composer.json":    `{"require": {"guzzlehttp/guzzle": "6.0.0"}}`,
	"app/bun.lock":         `{"lockfileVersion": 1, "packages": {"ws": ["ws@1.0.0", "", {}, "sha512-x"]}}`,
}

// Lockfiles and build manifests name what might be installed. A scan of an image
// holding them takes no package from any of these. This rests on the tools' own
// defaults for images, so it is checked against the real tools after every
// upgrade. It does not hold for the .NET files of TestRealToolsReadDotNetManifests.
//
// @spec RESULT-INPUT-011, RESULT-INPUT-003
func TestRealToolsListOnlyInstalledSoftware(t *testing.T) {
	checkOnlyInstalled(t, installedFiles)
}

// KNOWN GAP, awaiting a decision: Syft and Trivy read packages.lock.json, and
// Trivy reads packages.config, so RESULT-INPUT-011 is not met for .NET. Remove
// the Skip when it is.
func TestRealToolsReadDotNetManifests(t *testing.T) {
	t.Skip("known gap: .NET lockfiles and manifests are read; see the scanning design's open questions")
	files := maps.Clone(installedFiles)
	files["app/packages.config"] = `<packages><package id="jQuery" version="1.6.0" /></packages>`
	files["app/packages.lock.json"] = `{"version": 1, "dependencies": {"net8.0": {"Newtonsoft.Json": {"resolved": "9.0.1"}}}}`
	checkOnlyInstalled(t, files)
}

func checkOnlyInstalled(t *testing.T, files map[string]string) {
	t.Helper()
	snapshot := os.Getenv("SCAN_TEST_SNAPSHOT")
	if snapshot == "" {
		t.Skip("SCAN_TEST_SNAPSHOT is not set")
	}
	image := completeImage(t, files)

	limits := Limits{Time: 5 * time.Minute, OutputBytes: 256 << 20}
	scanner, err := New(Config{
		Syft: pinned(t, "syft"), Grype: pinned(t, "grype"), Trivy: pinned(t, "trivy"),
		CatalogLimits: limits, GrypeLimits: limits, TrivyLimits: limits,
		Log: logging.New(logging.Config{Out: io.Discard, Service: logging.ServiceWorker}),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := scanner.Scan(t.Context(), Request{
		ScanID: "123e4567-e89b-12d3-a456-426614174000", CorrelationID: "c", Attempt: 1,
		Layout: image, Snapshot: snapshot, Scratch: t.TempDir(), StartedAt: time.Now(),
	})

	names := func(packages []result.Package) []string {
		var out []string
		for _, p := range packages {
			out = append(out, p.Name)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	// The application's own package.json describes the application itself.
	want := []string{"installed", "openssl", "the-app"}
	if got := names(got.Cataloger.Packages); !slices.Equal(got, want) {
		t.Errorf("the cataloger listed %q, want %q", got, want)
	}
	for _, adapter := range got.Adapters {
		if adapter.Status != result.StatusSucceeded {
			t.Fatalf("%s: %s %s", adapter.Scanner, adapter.Status, adapter.Detail)
		}
		for _, p := range adapter.Packages {
			// Trivy lists a nameless Rust entry for the Cargo files.
			if p.Package.Name != "" && !slices.Contains(want, p.Package.Name) {
				t.Errorf("%s listed %s, which is not installed", adapter.Scanner, p.Package.Name)
			}
		}
		for _, f := range adapter.Findings {
			if !slices.Contains(want, f.Package.Name) {
				t.Errorf("%s reported %s in %s, which is not installed", adapter.Scanner, f.ReportedID, f.Package.Name)
			}
		}
	}
}
