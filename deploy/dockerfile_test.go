package deploy_test

import (
	"regexp"
	"strings"
	"testing"
)

type stage struct {
	name, from, body string
}

// stages splits the Dockerfile at each FROM.
func stages(t *testing.T) map[string]stage {
	t.Helper()
	text := string(read(t, "../Dockerfile"))
	out := map[string]stage{}
	re := regexp.MustCompile(`(?m)^FROM\s+(\S+)(?:\s+AS\s+(\S+))?\s*$`)
	locs := re.FindAllStringSubmatchIndex(text, -1)
	for i, loc := range locs {
		end := len(text)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		s := stage{from: text[loc[2]:loc[3]], body: text[loc[1]:end]}
		if loc[4] >= 0 {
			s.name = text[loc[4]:loc[5]]
		}
		out[s.name] = s
	}
	return out
}

var programs = []string{"api", "worker", "dbsync", "dbupdater", "migrate"}

// @spec DEPLOY-IMG-001, DEPLOY-IMG-002, DEPLOY-TEST-001
func TestEveryProgramHasATargetThatRunsAsItsUserFromAPinnedBase(t *testing.T) {
	all := stages(t)
	for _, p := range programs {
		s, ok := all[p]
		if !ok {
			t.Errorf("no target %s", p)
			continue
		}
		user := "10002"
		if p == "dbsync" || p == "dbupdater" {
			user = "10001"
		}
		if !regexp.MustCompile(`(?m)^USER\s+` + user + `\s*$`).MatchString(s.body) {
			t.Errorf("%s does not run as user %s", p, user)
		}
		if !regexp.MustCompile(`(?m)^ENTRYPOINT\s+\["/` + p + `"\]`).MatchString(s.body) {
			t.Errorf("%s has no exec-form entrypoint /%s", p, p)
		}
	}
	for name, s := range all {
		if _, isStage := all[s.from]; isStage || s.from == "scratch" {
			continue
		}
		if !strings.Contains(s.from, "@sha256:") || strings.Contains(s.from, ":latest") {
			t.Errorf("stage %q starts from %q, which has no digest", name, s.from)
		}
	}
	for _, p := range programs {
		if all[p].from == "scratch" || strings.Contains(all[p].body, "apt-get") || strings.Contains(all[p].body, "apk add") {
			t.Errorf("%s installs packages or is not built on a pinned base", p)
		}
	}
}

// Only the programs that run tools carry them.
// @spec DEPLOY-IMG-001, DEPLOY-IMG-003, DEPLOY-TEST-001
func TestOnlyTheWorkerAndTheUpdaterCarryTools(t *testing.T) {
	all := stages(t)
	for _, p := range programs {
		carries := strings.Contains(all[p].body, "/usr/local/bin/syft") || strings.Contains(all[p].body, "/usr/local/bin/grype") || strings.Contains(all[p].body, "/usr/local/bin/trivy")
		if want := p == "worker" || p == "dbupdater"; carries != want {
			t.Errorf("%s carries tools: %v, want %v", p, carries, want)
		}
	}
	text := string(read(t, "../Dockerfile"))
	if !strings.Contains(text, "scripts/install-tools.sh") {
		t.Error("the tools are not installed by scripts/install-tools.sh")
	}
	if strings.Contains(all["dbupdater"].body, "/usr/local/bin/syft") {
		t.Error("the updater carries Syft, which it does not run")
	}
}

// @spec DEPLOY-IMG-004, DEPLOY-TEST-001
func TestTheWorkerImageChecksAndSetsEachToolsDigest(t *testing.T) {
	text := string(read(t, "../Dockerfile"))
	worker := stages(t)["worker"].body
	for _, tool := range []string{"SYFT", "GRYPE", "TRIVY"} {
		if !strings.Contains(text, "ARG "+tool+"_SHA256") {
			t.Errorf("no build argument %s_SHA256", tool)
		}
		if !strings.Contains(worker, "ENV") || !regexp.MustCompile(`WHALEWATCH_`+tool+`_SHA256\s*=\s*\$\{?`+tool+`_SHA256`).MatchString(worker) {
			t.Errorf("the worker does not set WHALEWATCH_%s_SHA256 from the build argument", tool)
		}
		if !regexp.MustCompile(`sha256sum\s+-c`).MatchString(text) {
			t.Error("the build does not check a tool against its digest")
		}
	}
}

// @spec DEPLOY-IMG-005, DEPLOY-TEST-001
func TestTheLongRunningImagesCheckThemselves(t *testing.T) {
	all := stages(t)
	for _, p := range programs {
		has := regexp.MustCompile(`(?m)^HEALTHCHECK\b.*\["/` + p + `",\s*"--check"\]`).MatchString(all[p].body)
		if want := p != "dbupdater" && p != "migrate"; has != want { // the two that run once and exit
			t.Errorf("%s has a --check HEALTHCHECK: %v, want %v", p, has, want)
		}
	}
}

// @spec DEPLOY-IMG-006, DEPLOY-TEST-001
func TestTheBuildSetsTheProgramsVersion(t *testing.T) {
	if !strings.Contains(string(read(t, "../Dockerfile")), "-X main.version=") {
		t.Error("the build does not set main.version")
	}
}
