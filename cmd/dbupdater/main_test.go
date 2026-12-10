package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/s3store"
	"github.com/tgrecojr/whalewatch/internal/s3store/s3test"
	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/snapshottest"
)

func logged(t *testing.T, out *bytes.Buffer, event string) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["event"] == event {
			lines = append(lines, m)
		}
	}
	return lines
}

// upstream is what the stand-in tools "download": databases built a few hours ago,
// as the updater's fake upstream builds them.
func upstream(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	now := time.Now()
	if err := snapshottest.WriteGrype(dir, snapshottest.GrypeOptions{Built: now.Add(-4 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for name, built := range map[string]time.Time{snapshot.Trivy: now.Add(-3 * time.Hour), snapshot.TrivyJava: now.Add(-6 * time.Hour)} {
		if err := snapshottest.WriteTrivy(dir, name, snapshottest.TrivyOptions{Built: built}); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// tools puts stand-ins for Grype and Trivy on the search path. Each prints its
// version, and fetches by copying what upstream holds.
func tools(t *testing.T, src string, extra string) {
	t.Helper()
	bin := t.TempDir()
	grype := fmt.Sprintf(`#!/bin/sh
SRC=%q
%s
case "$1" in
  version) echo "Version: 0.122.1" ;;
  db) mkdir -p "$GRYPE_DB_CACHE_DIR" && cp -R "$SRC/grype/." "$GRYPE_DB_CACHE_DIR/" ;;
esac
`, src, extra)
	trivy := fmt.Sprintf(`#!/bin/sh
SRC=%q
%s
java=
cache=
for a in "$@"; do
  case "$a" in
    --version) echo "Version: 0.77.0"; exit 0 ;;
    --download-java-db-only) java=1 ;;
    --cache-dir=*) cache="${a#--cache-dir=}" ;;
  esac
done
if [ -n "$java" ]; then
  mkdir -p "$cache/java-db" && cp -R "$SRC/trivy/java-db/." "$cache/java-db/"
else
  mkdir -p "$cache/db" && cp -R "$SRC/trivy/db/." "$cache/db/"
fi
`, src, extra)
	for name, body := range map[string]string{"grype": grype, "trivy": trivy} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
}

// environment is a complete, valid environment for the updater, with a scratch
// directory of its own, a bucket on the test server, and a key.
func environment(t *testing.T) (map[string]string, string) {
	t.Helper()
	key := snapshottest.NewKey(t, "key-1")
	keyFile := filepath.Join(t.TempDir(), "signing.key")
	if err := os.WriteFile(keyFile, snapshottest.PrivateFile(key), 0o600); err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	t.Setenv("TMPDIR", scratch)
	return map[string]string{
		"WHALEWATCH_SNAPSHOT_STORE":            "s3://" + s3test.Bucket(t) + "/snapshots",
		"WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE": keyFile,
		"WHALEWATCH_SNAPSHOT_SIGNING_KEY_ID":   "key-1",
		"WHALEWATCH_S3_ENDPOINT":               s3test.Endpoint(t),
	}, scratch
}

// get reads the environment a test made. The digests of the tools, when the test
// set none, are those of the stand-ins on the search path, as an operator who
// had measured them would set.
func get(m map[string]string) func(string) string {
	return func(k string) string {
		if v, ok := m[k]; ok {
			return v
		}
		switch k {
		case "WHALEWATCH_GRYPE_SHA256":
			return digestOf("grype")
		case "WHALEWATCH_TRIVY_SHA256":
			return digestOf("trivy")
		}
		return ""
	}
}

func digestOf(tool string) string {
	path, err := exec.LookPath(tool)
	if err != nil {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return snapshottest.Sum(data)
}

// The tools are run only when their binaries are the ones the settings name.
//
// @spec DIST-UPD-034, DIST-CFG-002
func TestAProcessWhoseToolsAreNotTheOnesNamedRunsNeither(t *testing.T) {
	for name, c := range map[string]struct {
		set   map[string]string
		names string
	}{
		"a digest of another binary": {map[string]string{"WHALEWATCH_TRIVY_SHA256": strings.Repeat("0", 64)}, "WHALEWATCH_TRIVY_SHA256"},
		"a digest that is not one":   {map[string]string{"WHALEWATCH_GRYPE_SHA256": "hunter2"}, "WHALEWATCH_GRYPE_SHA256"},
		"no digest":                  {map[string]string{"WHALEWATCH_GRYPE_SHA256": "", "WHALEWATCH_TRIVY_SHA256": ""}, "WHALEWATCH_GRYPE_SHA256,WHALEWATCH_TRIVY_SHA256"},
	} {
		t.Run(name, func(t *testing.T) {
			record := t.TempDir()
			tools(t, upstream(t), fmt.Sprintf("touch %q/ran-$$", record))
			env, scratch := environment(t)
			for k, v := range c.set {
				env[k] = v
			}
			var out bytes.Buffer
			if code := run(context.Background(), get(env), &out); code != 1 {
				t.Fatalf("exit code %d: %s", code, out.String())
			}
			refused := logged(t, &out, "service.refused")
			if len(refused) != 1 || refused[0]["settings"] != c.names {
				t.Fatalf("service.refused %v, want it to name %s", refused, c.names)
			}
			if ran, _ := os.ReadDir(record); len(ran) != 0 {
				t.Errorf("a tool was run %d times", len(ran))
			}
			if strings.Contains(out.String(), "hunter2") {
				t.Errorf("a setting's value was logged: %s", out.String())
			}
			if _, _, ok := pointer(t, env); ok {
				t.Error("a pointer was written")
			}
			empty(t, scratch)
		})
	}
}

// The tool that was checked is the one that is run, whatever the search path
// says later.
//
// @spec DIST-UPD-034
func TestTheToolsThatWereCheckedAreTheOnesRun(t *testing.T) {
	tools(t, upstream(t), "")
	env, _ := environment(t)
	env["WHALEWATCH_GRYPE_SHA256"], env["WHALEWATCH_TRIVY_SHA256"] = strings.ToUpper(digestOf("grype")), digestOf("trivy")
	var out bytes.Buffer
	if code := run(context.Background(), get(env), &out); code != 0 {
		t.Fatalf("exit code %d: %s", code, out.String())
	}
	if _, _, ok := pointer(t, env); !ok {
		t.Fatal("no pointer was written")
	}
}

func empty(t *testing.T, dir string) {
	t.Helper()
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("the scratch directory holds %v, %v", entries, err)
	}
}

// pointer reads the store's pointer, and its entity tag.
func pointer(t *testing.T, env map[string]string) (snapshot.Pointer, string, bool) {
	t.Helper()
	loc, err := s3store.ParseLocation("WHALEWATCH_SNAPSHOT_STORE", env["WHALEWATCH_SNAPSHOT_STORE"])
	if err != nil {
		t.Fatal(err)
	}
	conn, err := s3store.Connect(context.Background(), s3store.Options{Endpoint: env["WHALEWATCH_S3_ENDPOINT"]})
	if err != nil {
		t.Fatal(err)
	}
	r, o, err := conn.Snapshots(loc).Get(context.Background(), snapshot.PointerKey)
	if err != nil {
		return snapshot.Pointer{}, "", false
	}
	defer func() { _ = r.Close() }()
	data, _ := io.ReadAll(r) //nolint:errcheck // a test read
	var p snapshot.Pointer
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	return p, o.ETag, true
}

// @spec DIST-UPD-002, DIST-UPD-021, DIST-UPD-022, DIST-UPD-026, DIST-UPD-027, DIST-UPD-028, DIST-CFG-001
func TestARunFetchesPublishesAndLeavesNothingBehind(t *testing.T) {
	tools(t, upstream(t), "")
	env, scratch := environment(t)
	var out bytes.Buffer
	if code := run(context.Background(), get(env), &out); code != 0 {
		t.Fatalf("exit code %d: %s", code, out.String())
	}
	published := logged(t, &out, "db.snapshot.published")
	if len(published) != 1 {
		t.Fatalf("%d publications: %s", len(published), out.String())
	}
	p, tag, ok := pointer(t, env)
	if !ok || p.ID != published[0]["snapshot_id"] {
		t.Fatalf("pointer %+v, published %v", p, published[0])
	}
	empty(t, scratch)
	lifecycle(t, &out, "COMPLETED")

	// Nothing new: the run ends well and publishes nothing.
	out.Reset()
	if code := run(context.Background(), get(env), &out); code != 0 {
		t.Fatalf("second run: exit code %d: %s", code, out.String())
	}
	if n := len(logged(t, &out, "db.snapshot.published")); n != 0 {
		t.Errorf("a second run published %d snapshots", n)
	}
	if _, again, _ := pointer(t, env); again != tag {
		t.Error("a run with nothing new replaced the pointer")
	}
	empty(t, scratch)
}

// The manifest names the versions of the tools that fetched.
// @spec DIST-UPD-002, DIST-UPD-026
func TestTheManifestNamesTheToolsVersions(t *testing.T) {
	tools(t, upstream(t), "")
	env, _ := environment(t)
	var out bytes.Buffer
	if code := run(context.Background(), get(env), &out); code != 0 {
		t.Fatalf("exit code %d: %s", code, out.String())
	}
	p, _, _ := pointer(t, env)
	loc, _ := s3store.ParseLocation("WHALEWATCH_SNAPSHOT_STORE", env["WHALEWATCH_SNAPSHOT_STORE"]) //nolint:errcheck // checked by pointer
	conn, err := s3store.Connect(context.Background(), s3store.Options{Endpoint: env["WHALEWATCH_S3_ENDPOINT"]})
	if err != nil {
		t.Fatal(err)
	}
	r, _, err := conn.Snapshots(loc).Get(context.Background(), snapshot.ManifestKey(p.ID))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	data, _ := io.ReadAll(r) //nolint:errcheck // a test read
	var m snapshot.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if m.Tools != (snapshot.Tools{Grype: "0.122.1", Trivy: "0.77.0"}) {
		t.Errorf("tools %+v", m.Tools)
	}
}

// Fetches that fail are events, and the run still ends well.
// @spec DIST-UPD-024, DIST-UPD-027, DIST-OBS-004
func TestARunWhoseFetchesAllFailEndsWellAndPublishesNothing(t *testing.T) {
	tools(t, upstream(t), `[ "$1" = version ] || [ "$1" = --version ] || { echo "SECRET-TOOL-OUTPUT"; exit 1; }`)
	env, scratch := environment(t)
	var out bytes.Buffer
	if code := run(context.Background(), get(env), &out); code != 0 {
		t.Fatalf("exit code %d: %s", code, out.String())
	}
	failed := logged(t, &out, "db.fetch.failed")
	if len(failed) != 3 {
		t.Fatalf("%d fetch failures: %s", len(failed), out.String())
	}
	for _, f := range failed {
		if f["error_code"] != "UPSTREAM_UNAVAILABLE" {
			t.Errorf("event %v", f)
		}
	}
	if strings.Contains(out.String(), "SECRET") {
		t.Error("a tool's output was logged")
	}
	if _, _, ok := pointer(t, env); ok {
		t.Error("a pointer was written")
	}
	empty(t, scratch)
}

// A run that cannot publish fails.
// @spec DIST-UPD-027, DIST-UPD-019
func TestARunThatCannotUseTheStoreExitsOne(t *testing.T) {
	tools(t, upstream(t), "")
	env, scratch := environment(t)
	env["WHALEWATCH_SNAPSHOT_STORE"] = "s3://no-such-bucket-" + strconv.Itoa(os.Getpid()) + "/snapshots"
	var out bytes.Buffer
	if code := run(context.Background(), get(env), &out); code != 1 {
		t.Fatalf("exit code %d: %s", code, out.String())
	}
	failed := logged(t, &out, "db.publish.failed")
	if len(failed) != 1 || failed[0]["error_code"] != "STORAGE_UNAVAILABLE" {
		t.Fatalf("publish failures %v", failed)
	}
	empty(t, scratch)
	lifecycle(t, &out, "FAILED")
}

// lifecycle requires one service.started before everything else the run logged
// and one service.stopping after it, with the reason; with no reason, neither.
//
// @spec OBS-DATA-008
func lifecycle(t *testing.T, out *bytes.Buffer, reason string) {
	t.Helper()
	started, stopping := logged(t, out, "service.started"), logged(t, out, "service.stopping")
	if reason == "" {
		if len(started)+len(stopping) != 0 {
			t.Errorf("a process that did not start logged a start or a stop: %s", out.String())
		}
		return
	}
	if len(started) != 1 || len(stopping) != 1 || stopping[0]["reason_code"] != reason || started[0]["service"] != "db-updater" {
		t.Fatalf("service.started %v, service.stopping %v, want one each, stopping for %s", started, stopping, reason)
	}
	all := strings.Split(strings.TrimSpace(out.String()), "\n")
	if !strings.Contains(all[0], `"service.started"`) || !strings.Contains(all[len(all)-1], `"service.stopping"`) {
		t.Errorf("the start is not first or the stop is not last: %s", out.String())
	}
}

// A setting that still holds the placeholder of the deployment's definitions
// was never set, wherever the process reads it.
//
// @spec API-CFG-005
func TestASettingThatStillHoldsThePlaceholderIsRefused(t *testing.T) {
	for _, name := range []string{
		"WHALEWATCH_SNAPSHOT_STORE", "WHALEWATCH_SNAPSHOT_SIGNING_KEY_ID", "WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE",
		"WHALEWATCH_S3_ENDPOINT", "WHALEWATCH_GRYPE_DB_URL", "WHALEWATCH_TRIVY_DB_REPOSITORY", "WHALEWATCH_GRYPE_SHA256",
	} {
		t.Run(name, func(t *testing.T) {
			tools(t, upstream(t), "")
			env, _ := environment(t)
			env[name] = "x-REPLACE_ME-x"
			var out bytes.Buffer
			if code := run(context.Background(), get(env), &out); code != 1 {
				t.Fatalf("exit code %d, want 1: %s", code, out.String())
			}
			refused := logged(t, &out, "service.refused")
			if len(refused) != 1 || refused[0]["settings"] != name {
				t.Errorf("service.refused %v, want it to name %s alone", refused, name)
			}
			if strings.Contains(out.String(), "REPLACE_ME") {
				t.Errorf("the value was logged: %s", out.String())
			}
			lifecycle(t, &out, "")
		})
	}
}

// @spec DIST-UPD-026, DIST-UPD-027
func TestAProcessWhoseToolsVersionsCannotBeReadDoesNotStart(t *testing.T) {
	src := upstream(t)
	tools(t, src, `[ "$1" = version ] || [ "$1" = --version ] && exit 1`)
	env, scratch := environment(t)
	var out bytes.Buffer
	if code := run(context.Background(), get(env), &out); code != 1 {
		t.Fatalf("exit code %d: %s", code, out.String())
	}
	if n := len(logged(t, &out, "service.refused")); n != 1 {
		t.Errorf("%d service.refused lines: %s", n, out.String())
	}
	if n := len(logged(t, &out, "db.fetch.failed")); n != 0 {
		t.Errorf("a database was fetched by a process that did not start")
	}
	if _, _, ok := pointer(t, env); ok {
		t.Error("a pointer was written")
	}
	empty(t, scratch)
}

// @spec DIST-CFG-002, DIST-UPD-027
func TestAProcessThatCannotStartNamesWhatIsWrongAndExitsNonZero(t *testing.T) {
	var out bytes.Buffer
	if code := run(context.Background(), func(string) string { return "" }, &out); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	refused := logged(t, &out, "service.refused")
	if len(refused) != 1 {
		t.Fatalf("%d service.refused lines in %q, want 1", len(refused), out.String())
	}
	lifecycle(t, &out, "")
	for _, name := range []string{
		"WHALEWATCH_SNAPSHOT_STORE", "WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE", "WHALEWATCH_SNAPSHOT_SIGNING_KEY_ID",
		"WHALEWATCH_GRYPE_SHA256", "WHALEWATCH_TRIVY_SHA256",
	} {
		if !strings.Contains(refused[0]["settings"].(string), name) {
			t.Errorf("settings %v does not name %s", refused[0]["settings"], name)
		}
	}
}

// @spec DIST-CFG-002, STORE-CFG-002, STORE-CFG-005, DIST-UPD-021, DIST-UPD-022
func TestAProcessWithASettingThatIsNotUsableNamesItAndWritesNoValue(t *testing.T) {
	tools(t, upstream(t), "")
	for name, c := range map[string]struct{ set, value string }{
		"a store that is not s3":            {"WHALEWATCH_SNAPSHOT_STORE", "http://user:hunter2@bucket/x"},
		"an endpoint without TLS":           {"WHALEWATCH_S3_ENDPOINT", "http://user:hunter2@s3.example.com"},
		"a Grype listing over plain HTTP":   {"WHALEWATCH_GRYPE_DB_URL", "http://hunter2.example.com/l.json"},
		"a Trivy repository that is a flag": {"WHALEWATCH_TRIVY_DB_REPOSITORY", "--hunter2"},
		"a duration that is not one":        {"WHALEWATCH_DATABASE_MAX_AGE", "hunter2"},
	} {
		t.Run(name, func(t *testing.T) {
			env, scratch := environment(t)
			env[c.set] = c.value
			var out bytes.Buffer
			if code := run(context.Background(), get(env), &out); code != 1 {
				t.Errorf("exit code %d, want 1", code)
			}
			refused := logged(t, &out, "service.refused")
			if len(refused) != 1 || refused[0]["settings"] != c.set {
				t.Errorf("service.refused %v, want it to name %s", refused, c.set)
			}
			if strings.Contains(out.String(), "hunter2") {
				t.Errorf("a setting's value was logged: %s", out.String())
			}
			empty(t, scratch)
		})
	}
}

// A process that is told to stop stops its tools and their children, removes what
// it made, writes nothing, and exits 1, whatever its run had reached.
// @spec DIST-UPD-025, DIST-UPD-027, DIST-UPD-028
func TestAProcessThatIsStoppedStopsItsToolsAndExitsOne(t *testing.T) {
	record := t.TempDir()
	tools(t, upstream(t), fmt.Sprintf(`
if [ "$1" != version ] && [ "$1" != --version ]; then
  sleep 60 &
  echo $! > %q/child
  wait
fi`, record))
	env, scratch := environment(t)
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- run(ctx, get(env), &out) }()

	var child int
	for range 250 {
		if data, err := os.ReadFile(filepath.Join(record, "child")); err == nil && strings.TrimSpace(string(data)) != "" {
			child, _ = strconv.Atoi(strings.TrimSpace(string(data))) //nolint:errcheck // checked below
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if child == 0 {
		cancel()
		t.Fatal("the tool did not start")
	}
	cancel()
	select {
	case code := <-done:
		if code != 1 {
			t.Errorf("exit code %d, want 1", code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the process did not stop")
	}
	for range 100 {
		if syscall.Kill(child, 0) != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if syscall.Kill(child, 0) == nil {
		_ = syscall.Kill(child, syscall.SIGKILL)
		t.Error("the tool's child is still running")
	}
	if n := len(logged(t, &out, "db.fetch.failed")); n != 0 {
		t.Errorf("%d fetch failures were logged for a run that was stopped", n)
	}
	lifecycle(t, &out, "SHUTDOWN")
	if _, _, ok := pointer(t, env); ok {
		t.Error("a pointer was written")
	}
	empty(t, scratch)
}

// loginEnvironment adds a Trivy mirror login and the repositories it needs.
func loginEnvironment(t *testing.T, env map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for variable, content := range map[string]string{
		"WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE": "robot-hunter2\n",
		"WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE": "pass-hunter2\n",
	} {
		file := filepath.Join(dir, strings.ToLower(variable))
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		env[variable] = file
	}
	env["WHALEWATCH_TRIVY_DB_REPOSITORY"] = "registry.example.com/trivy-db:2"
	env["WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY"] = "registry.example.com/trivy-java-db:1"
}

// A run with the login gives it to Trivy's two downloads and to nothing else, and
// writes it nowhere: not the log, and not the store.
//
// @spec DIST-UPD-030, DIST-SEC-006, DIST-TEST-006
func TestATrivyMirrorLoginReachesTrivyAndNothingElse(t *testing.T) {
	record := filepath.Join(t.TempDir(), "record")
	tools(t, upstream(t), fmt.Sprintf(`echo "$(basename "$0") $1 user=$TRIVY_USERNAME password=$TRIVY_PASSWORD" >> %q`, record))
	env, scratch := environment(t)
	loginEnvironment(t, env)
	var out bytes.Buffer
	if code := run(context.Background(), get(env), &out); code != 0 {
		t.Fatalf("exit code %d: %s", code, out.String())
	}
	data, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	var downloads int
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		hasLogin := strings.Contains(line, "user=robot-hunter2 password=pass-hunter2")
		switch {
		case strings.HasPrefix(line, "trivy image"):
			downloads++
			if !hasLogin {
				t.Errorf("a Trivy download without the login: %q", line)
			}
		case hasLogin || strings.Contains(line, "hunter2"):
			t.Errorf("a run that is not a download was given the login: %q", line)
		}
	}
	if downloads != 2 {
		t.Errorf("%d Trivy downloads, want 2:\n%s", downloads, data)
	}
	if strings.Contains(out.String(), "hunter2") {
		t.Errorf("the login was logged: %s", out.String())
	}
	empty(t, scratch)
}

// @spec DIST-CFG-003, DIST-CFG-002, DIST-SEC-006, DIST-TEST-006
func TestAProcessWithAMirrorLoginItCannotUseNamesItAndWritesNoValue(t *testing.T) {
	tools(t, upstream(t), "")
	for name, c := range map[string]struct {
		change func(map[string]string)
		names  string
	}{
		"only the username": {func(m map[string]string) { delete(m, "WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE") }, "WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE"},
		"no repositories": {func(m map[string]string) {
			delete(m, "WHALEWATCH_TRIVY_DB_REPOSITORY")
			delete(m, "WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY")
		}, "WHALEWATCH_TRIVY_DB_REPOSITORY,WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY"},
	} {
		t.Run(name, func(t *testing.T) {
			env, scratch := environment(t)
			loginEnvironment(t, env)
			c.change(env)
			var out bytes.Buffer
			if code := run(context.Background(), get(env), &out); code != 1 {
				t.Errorf("exit code %d, want 1", code)
			}
			refused := logged(t, &out, "service.refused")
			if len(refused) != 1 || refused[0]["settings"] != c.names {
				t.Errorf("service.refused %v, want it to name %s", refused, c.names)
			}
			if strings.Contains(out.String(), "hunter2") {
				t.Errorf("the login was logged: %s", out.String())
			}
			empty(t, scratch)
		})
	}
}
