package deploy_test

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

type workflow struct {
	// YAML reads the key "on" as the boolean true, which becomes this name.
	On          map[string]any `json:"true"`
	Permissions map[string]any `json:"permissions"`
	Jobs        map[string]struct {
		Permissions map[string]any `json:"permissions"`
		Steps       []struct {
			Uses string `json:"uses"`
			Run  string `json:"run"`
		} `json:"steps"`
	} `json:"jobs"`
}

func workflowsOf(t *testing.T) map[string]workflow {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.yml"))
	if err != nil || len(files) < 2 {
		t.Fatalf("want the CI and the release workflows, found %v (%v)", files, err)
	}
	all := map[string]workflow{}
	for _, f := range files {
		var w workflow
		if err := yaml.Unmarshal(read(t, f), &w); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		all[filepath.Base(f)] = w
	}
	return all
}

// Every action is named by commit, and a workflow may read the repository and
// no more, except the one job that publishes.
//
// @spec DEPLOY-CI-004
func TestActionsArePinnedAndPermissionsAreLeast(t *testing.T) {
	pinned := regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$`)
	for name, w := range workflowsOf(t) {
		if len(w.Permissions) != 1 || w.Permissions["contents"] != "read" {
			t.Errorf("%s: the workflow's permissions are %v, want only reading the contents", name, w.Permissions)
		}
		uses := 0
		for job, j := range w.Jobs {
			for _, s := range j.Steps {
				if s.Uses == "" {
					continue
				}
				uses++
				if !pinned.MatchString(s.Uses) {
					t.Errorf("%s/%s: the action %q is not named by a full commit hash", name, job, s.Uses)
				}
			}
			publishes := name == "release.yml" && job == "images"
			switch {
			case publishes && (len(j.Permissions) != 2 || j.Permissions["contents"] != "read" || j.Permissions["packages"] != "write"):
				t.Errorf("%s/%s: permissions %v, want reading the contents and writing packages", name, job, j.Permissions)
			case !publishes && j.Permissions != nil:
				t.Errorf("%s/%s: the job is given permissions %v, and uses none beyond the workflow's", name, job, j.Permissions)
			}
		}
		if uses == 0 {
			t.Errorf("%s uses no action, so the check looked at nothing", name)
		}
	}
}

// @spec DEPLOY-CI-001, DEPLOY-CI-002, DEPLOY-CI-003
func TestCIChecksVulnerabilitiesImagesAndConfinement(t *testing.T) {
	ci := workflowsOf(t)["ci.yml"]
	runs := func(job string) string {
		var all []string
		for _, s := range ci.Jobs[job].Steps {
			all = append(all, s.Run)
		}
		return strings.Join(all, "\n")
	}
	if !regexp.MustCompile(`go run golang\.org/x/vuln/cmd/govulncheck@v[0-9.]+ \./\.\.\.`).MatchString(runs("vulnerabilities")) {
		t.Error("no job runs a pinned govulncheck over the module")
	}
	deploy := runs("deploy")
	if !strings.Contains(deploy, "scripts/build-images.sh") || !strings.Contains(deploy, "scripts/install-tools.sh") || !strings.Contains(deploy, "scripts/scan-images.sh") {
		t.Error("the deploy job does not build the images and scan them with the pinned Trivy")
	}
	scan := string(read(t, filepath.Join("..", "scripts", "scan-images.sh")))
	for _, flag := range []string{"--severity HIGH,CRITICAL", "--ignore-unfixed", "--exit-code 1"} {
		if !strings.Contains(scan, flag) {
			t.Errorf("the image scan lacks %s", flag)
		}
	}
	for _, program := range programs {
		if !regexp.MustCompile(`targets=\([^)]*\b` + program + `\b`).MatchString(scan) {
			t.Errorf("the image scan leaves out %s", program)
		}
	}
	text := string(read(t, filepath.Join("..", ".github", "workflows", "ci.yml")))
	confinement := regexp.MustCompile(`(?s)\n  confinement:\n.*?\n  [a-z]+:\n`).FindString(text)
	if !strings.Contains(confinement, `WHALEWATCH_REQUIRE_CONFINEMENT: "1"`) || !strings.Contains(confinement, "./internal/confine/...") {
		t.Errorf("the confinement job does not run the confinement tests with confinement required:\n%s", confinement)
	}
	// The variable is the one the tests read.
	if !strings.Contains(string(read(t, filepath.Join("..", "internal", "confine", "confine_linux_test.go"))), `"WHALEWATCH_REQUIRE_CONFINEMENT"`) {
		t.Error("the confinement tests do not read the variable CI sets")
	}
}

// @spec DEPLOY-CI-005
func TestOnlyAVersionTagPublishesImages(t *testing.T) {
	all := workflowsOf(t)
	release := all["release.yml"]
	push, _ := release.On["push"].(map[string]any) //nolint:errcheck // checked below
	tags, _ := push["tags"].([]any)                //nolint:errcheck // checked below
	if len(release.On) != 1 || len(push) != 1 || len(tags) != 1 || tags[0] != "v*" {
		t.Errorf("the release workflow runs on %v, want only a pushed tag that begins with v", release.On)
	}
	text := string(read(t, filepath.Join("..", ".github", "workflows", "release.yml")))
	for _, must := range []string{"ghcr.io/", "github.repository_owner", "github.ref_name", "scripts/build-images.sh", "docker push"} {
		if !strings.Contains(text, must) {
			t.Errorf("the release workflow lacks %s", must)
		}
	}
	for _, program := range programs {
		if !regexp.MustCompile(`for program in [^;]*\b` + program + `\b`).MatchString(text) {
			t.Errorf("the release pushes no image of %s", program)
		}
	}
	for name := range all {
		if name == "release.yml" {
			continue
		}
		other := string(read(t, filepath.Join("..", ".github", "workflows", name)))
		if strings.Contains(other, "docker push") || strings.Contains(other, "docker login") || strings.Contains(other, "packages: write") {
			t.Errorf("%s publishes, logs in, or may write packages", name)
		}
	}
}

// Renovate's rule for the test scripts' images finds the pin in each script.
//
// @spec DEPLOY-CI-006
func TestRenovateCoversTheTestScriptsImages(t *testing.T) {
	var config struct {
		CustomManagers []struct {
			ManagerFilePatterns []string `json:"managerFilePatterns"`
			MatchStrings        []string `json:"matchStrings"`
			DatasourceTemplate  string   `json:"datasourceTemplate"`
		} `json:"customManagers"`
	}
	if err := json.Unmarshal(read(t, filepath.Join("..", "renovate.json")), &config); err != nil {
		t.Fatal(err)
	}
	for _, script := range []string{"scripts/with-postgres.sh", "scripts/with-s3.sh"} {
		found := false
		for _, m := range config.CustomManagers {
			for _, pattern := range m.ManagerFilePatterns {
				files, err := regexp.Compile(strings.Trim(pattern, "/"))
				if err != nil || !files.MatchString(script) || m.DatasourceTemplate != "docker" {
					continue
				}
				for _, match := range m.MatchStrings {
					pin, err := regexp.Compile(match)
					if err != nil {
						t.Fatalf("the rule %q does not compile: %v", match, err)
					}
					got := pin.FindStringSubmatch(string(read(t, filepath.Join("..", script))))
					if got != nil && got[pin.SubexpIndex("depName")] != "" && strings.HasPrefix(got[pin.SubexpIndex("currentDigest")], "sha256:") {
						found = true
					}
				}
			}
		}
		if !found {
			t.Errorf("no Renovate rule finds the image pinned in %s", script)
		}
	}
}
