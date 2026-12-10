package toolfetch_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/snapshot"
	"github.com/tgrecojr/whalewatch/internal/snapshot/updater/toolfetch"
)

// standIns are tools that record how they were run, into a directory the test
// names, and do what the test's script says.
type standIns struct {
	bin    string // on the search path
	record string // where the stand-ins write
}

// install puts stand-in tools first on the search path. Each script gets RECORD,
// the directory to write to, as a variable of the script and not of its environment.
func install(t *testing.T, grype, trivy string) standIns {
	t.Helper()
	s := standIns{bin: t.TempDir(), record: t.TempDir()}
	for name, body := range map[string]string{"grype": grype, "trivy": trivy} {
		script := fmt.Sprintf("#!/bin/sh\nRECORD=%q\n%s\n", s.record, body)
		if err := os.WriteFile(filepath.Join(s.bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", s.bin+":/usr/bin:/bin")
	return s
}

// recordCall is a script fragment that writes the arguments and environment of
// the run, one per line.
const recordCall = `
n=$(ls "$RECORD" | wc -l | tr -d ' ')
out="$RECORD/call-$n"
for a in "$@"; do echo "arg:$a"; done > "$out"
env | sort | sed 's/^/env:/' >> "$out"
echo "cwd:$(pwd)" >> "$out"
`

type call struct {
	args []string
	env  map[string]string
	cwd  string
}

func (s standIns) calls(t *testing.T) []call {
	t.Helper()
	entries, err := os.ReadDir(s.record)
	if err != nil {
		t.Fatal(err)
	}
	var out []call
	for i := range entries {
		data, err := os.ReadFile(filepath.Join(s.record, fmt.Sprintf("call-%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		c := call{env: map[string]string{}}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			switch {
			case strings.HasPrefix(line, "arg:"):
				c.args = append(c.args, strings.TrimPrefix(line, "arg:"))
			case strings.HasPrefix(line, "env:"):
				k, v, _ := strings.Cut(strings.TrimPrefix(line, "env:"), "=")
				c.env[k] = v
			case strings.HasPrefix(line, "cwd:"):
				c.cwd = strings.TrimPrefix(line, "cwd:")
			}
		}
		out = append(out, c)
	}
	return out
}

func only(t *testing.T, s standIns) call {
	t.Helper()
	calls := s.calls(t)
	if len(calls) != 1 {
		t.Fatalf("%d runs of a tool", len(calls))
	}
	return calls[0]
}

// @spec DIST-UPD-021, DIST-TEST-007
func TestGrypeIsRunAsADatabaseUpdate(t *testing.T) {
	scratch, dir := t.TempDir(), t.TempDir()
	s := install(t, recordCall, "exit 9")
	f := toolfetch.New(toolfetch.Config{Scratch: scratch, GrypeDBURL: "https://mirror.example.com/listing.json"})
	if err := f.Fetch(context.Background(), snapshot.Grype, dir); err != nil {
		t.Fatal(err)
	}
	c := only(t, s)
	if !slices.Equal(c.args, []string{"db", "update"}) {
		t.Errorf("arguments %q", c.args)
	}
	if c.env["GRYPE_DB_CACHE_DIR"] != filepath.Join(dir, "grype") || c.env["GRYPE_DB_UPDATE_URL"] != "https://mirror.example.com/listing.json" ||
		c.env["GRYPE_CHECK_FOR_APP_UPDATE"] != "false" {
		t.Errorf("settings %v", c.env)
	}

	// With no listing configured Grype's own is left alone.
	s = install(t, recordCall, "exit 9")
	if err := toolfetch.New(toolfetch.Config{Scratch: scratch}).Fetch(context.Background(), snapshot.Grype, dir); err != nil {
		t.Fatal(err)
	}
	if _, set := only(t, s).env["GRYPE_DB_UPDATE_URL"]; set {
		t.Error("a listing URL was given when none is configured")
	}
}

// @spec DIST-UPD-022, DIST-TEST-007
func TestTrivyIsRunToDownloadItsDatabases(t *testing.T) {
	scratch := t.TempDir()
	for _, c := range []struct {
		name, flag, repoFlag, repo string
	}{
		{snapshot.Trivy, "--download-db-only", "--db-repository", "registry.example.com/trivy-db:2"},
		{snapshot.TrivyJava, "--download-java-db-only", "--java-db-repository", "registry.example.com/trivy-java-db:1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			s := install(t, "exit 9", recordCall)
			cfg := toolfetch.Config{Scratch: scratch, TrivyDBRepository: "registry.example.com/trivy-db:2", TrivyJavaDBRepository: "registry.example.com/trivy-java-db:1"}
			if err := toolfetch.New(cfg).Fetch(context.Background(), c.name, dir); err != nil {
				t.Fatal(err)
			}
			want := []string{"image", c.flag, "--skip-version-check", "--no-progress", "--cache-dir=" + filepath.Join(dir, "trivy"), c.repoFlag + "=" + c.repo}
			if got := only(t, s).args; !slices.Equal(got, want) {
				t.Errorf("arguments %q, want %q", got, want)
			}

			s = install(t, "exit 9", recordCall)
			if err := toolfetch.New(toolfetch.Config{Scratch: scratch}).Fetch(context.Background(), c.name, dir); err != nil {
				t.Fatal(err)
			}
			for _, a := range only(t, s).args {
				if strings.Contains(a, "repository") {
					t.Errorf("a repository was given when none is configured: %q", a)
				}
			}
		})
	}
}

// @spec DIST-UPD-023
func TestAToolIsGivenOnlyWhatItNeeds(t *testing.T) {
	scratch, dir := t.TempDir(), t.TempDir()
	for k, v := range map[string]string{
		"AWS_ACCESS_KEY_ID": "AKIDSECRET", "AWS_SECRET_ACCESS_KEY": "the-secret", "AWS_SESSION_TOKEN": "token",
		"WHALEWATCH_SNAPSHOT_SIGNING_KEY_FILE": "/keys/signing", "GRYPE_DB_AUTO_UPDATE": "true", "TRIVY_USERNAME": "someone",
		"HTTPS_PROXY": "http://proxy.example.com:3128", "NO_PROXY": "internal", "https_proxy": "http://proxy.example.com:3128", "no_proxy": "internal",
		"SSL_CERT_FILE": "/certs/ca.pem", "SSL_CERT_DIR": "/certs",
	} {
		t.Setenv(k, v)
	}
	for _, name := range []string{snapshot.Grype, snapshot.Trivy, snapshot.TrivyJava} {
		t.Run(name, func(t *testing.T) {
			s := install(t, recordCall, recordCall+"# another binary")
			if err := toolfetch.New(toolfetch.Config{Scratch: scratch, GrypeDBURL: "https://mirror.example.com/l.json"}).Fetch(context.Background(), name, dir); err != nil {
				t.Fatal(err)
			}
			c := only(t, s)
			allowed := []string{
				"PATH", "HOME", "TMPDIR", "HTTPS_PROXY", "NO_PROXY", "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR",
				"GRYPE_DB_CACHE_DIR", "GRYPE_DB_UPDATE_URL", "GRYPE_CHECK_FOR_APP_UPDATE",
				"PWD", "SHLVL", "_", "OLDPWD", // what a shell adds
			}
			for k := range c.env {
				if !slices.Contains(allowed, k) {
					t.Errorf("the tool was given %s", k)
				}
			}
			for k, want := range map[string]string{
				"HTTPS_PROXY": "http://proxy.example.com:3128", "NO_PROXY": "internal", "https_proxy": "http://proxy.example.com:3128",
				"no_proxy": "internal", "SSL_CERT_FILE": "/certs/ca.pem", "SSL_CERT_DIR": "/certs",
			} {
				if c.env[k] != want {
					t.Errorf("%s is %q, want %q", k, c.env[k], want)
				}
			}
			for _, k := range []string{"HOME", "TMPDIR"} {
				v := c.env[k]
				if !strings.HasPrefix(v, scratch+string(filepath.Separator)) || strings.HasPrefix(v, dir) {
					t.Errorf("%s is %q, want a directory in the scratch directory and not in the database's", k, v)
				}
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Errorf("the database's directory holds %v, %v", entries, err)
			}
			if entries, err := os.ReadDir(scratch); err != nil || len(entries) != 0 {
				t.Errorf("the scratch directory was not cleared: %v, %v", entries, err)
			}
		})
	}
}

// A tool is the one found on the updater's own search path.
// @spec DIST-UPD-023
func TestAToolIsFoundOnTheUpdatersPath(t *testing.T) {
	s := install(t, recordCall, recordCall+"# another binary")
	if err := toolfetch.New(toolfetch.Config{Scratch: t.TempDir()}).Fetch(context.Background(), snapshot.Grype, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(only(t, s).env["PATH"], s.bin) {
		t.Errorf("PATH %q", only(t, s).env["PATH"])
	}
}

// @spec DIST-UPD-024, DIST-OBS-004
func TestAToolThatFailsIsAFailedFetchAndItsOutputIsNotKept(t *testing.T) {
	install(t, `echo "SECRET-OUTPUT token=abc"; echo "SECRET-ERROR" >&2; exit 3`, "exit 0")
	err := toolfetch.New(toolfetch.Config{Scratch: t.TempDir()}).Fetch(context.Background(), snapshot.Grype, t.TempDir())
	if err == nil {
		t.Fatal("a failed tool was a success")
	}
	if strings.Contains(err.Error(), "SECRET") {
		t.Errorf("the tool's output is in the error: %v", err)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a failure is not a stop: %v", err)
	}
}

// A tool that ends well is judged by the updater's checks and not by this package.
// @spec DIST-UPD-024
func TestAToolThatSucceedsIsASuccessWhateverItLeft(t *testing.T) {
	install(t, "exit 0", "exit 0")
	if err := toolfetch.New(toolfetch.Config{Scratch: t.TempDir()}).Fetch(context.Background(), snapshot.Grype, t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

// A tool that is not on the search path is a fetch that failed.
// @spec DIST-UPD-024
func TestAToolThatCannotBeStartedIsAFailedFetch(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if err := toolfetch.New(toolfetch.Config{Scratch: t.TempDir()}).Fetch(context.Background(), snapshot.Trivy, t.TempDir()); err == nil {
		t.Fatal("no error")
	}
}

// alive says whether a process exists.
func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// background is a script fragment that starts a long-lived child of the tool, as
// a tool's own helper would be, and records its process ID.
const background = `
sleep 60 &
echo $! > "$RECORD/child"
wait
`

func childOf(t *testing.T, s standIns) int {
	t.Helper()
	for range 100 {
		if data, err := os.ReadFile(filepath.Join(s.record, "child")); err == nil && strings.TrimSpace(string(data)) != "" {
			pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
			if err != nil {
				t.Fatal(err)
			}
			return pid
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the tool did not start its child")
	return 0
}

func gone(t *testing.T, pid int) {
	t.Helper()
	for range 100 {
		if !alive(pid) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Errorf("process %d is still running", pid)
}

// @spec DIST-UPD-029
func TestAToolThatRunsTooLongIsStoppedWithItsChildren(t *testing.T) {
	s := install(t, background, "exit 0")
	began := time.Now()
	err := toolfetch.New(toolfetch.Config{Scratch: t.TempDir(), Limit: 300 * time.Millisecond}).Fetch(context.Background(), snapshot.Grype, t.TempDir())
	if err == nil {
		t.Fatal("a tool that ran past its limit succeeded")
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
	if errors.Is(err, context.Canceled) {
		t.Errorf("the limit is not the caller's stop: %v", err)
	}
	gone(t, childOf(t, s))
}

// @spec DIST-UPD-025
func TestAToolIsStoppedWithItsChildrenWhenTheRunIsStopped(t *testing.T) {
	s := install(t, "exit 0", background)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- toolfetch.New(toolfetch.Config{Scratch: t.TempDir()}).Fetch(ctx, snapshot.Trivy, t.TempDir())
	}()
	child := childOf(t, s)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error %v, want the context's", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the fetch did not stop")
	}
	gone(t, child)
}

// @spec DIST-UPD-026
func TestVersionsAreReadFromTheTools(t *testing.T) {
	grype := `cat <<'EOF'
Application:         grype
Version:             0.122.1
BuildDate:           2026-11-18T13:25:23Z
Syft Version:        v1.57.2
Supported DB Schema: 6
EOF`
	trivy := `cat <<'EOF'
Version: 0.77.0
Vulnerability DB:
  Version: 2
  UpdatedAt: 2024-04-12 18:10:50.275607572 +0000 UTC
EOF`
	s := install(t, grype+"\n"+recordCall, trivy+"\n"+recordCall)
	got, err := toolfetch.New(toolfetch.Config{Scratch: t.TempDir()}).Versions(context.Background())
	if err != nil || got != (snapshot.Tools{Grype: "0.122.1", Trivy: "0.77.0"}) {
		t.Fatalf("%+v, %v", got, err)
	}
	calls := s.calls(t)
	if len(calls) != 2 {
		t.Fatalf("%d runs", len(calls))
	}
	for _, c := range calls {
		if !slices.Equal(c.args, []string{"version"}) && !slices.Equal(c.args, []string{"--version"}) {
			t.Errorf("arguments %q", c.args)
		}
	}
	if _, err := os.Stat(calls[0].env["HOME"]); err == nil {
		t.Errorf("the tool's home directory %s was left", calls[0].env["HOME"])
	}
}

// @spec DIST-UPD-026
func TestVersionsThatCannotBeReadAreAnError(t *testing.T) {
	good := "echo 'Version: 1.2.3'"
	for name, c := range map[string]struct{ grype, trivy string }{
		"Grype fails":              {"exit 1", good},
		"Trivy fails":              {good, "exit 1"},
		"Grype prints no version":  {"echo 'Application: grype'", good},
		"Trivy prints nonsense":    {good, "echo 'Version: latest'"},
		"a version with a command": {"echo 'Version: 1.2.3; echo pwned'", good},
		"an empty version":         {good, "echo 'Version:'"},
	} {
		t.Run(name, func(t *testing.T) {
			install(t, c.grype, c.trivy)
			if got, err := toolfetch.New(toolfetch.Config{Scratch: t.TempDir()}).Versions(context.Background()); err == nil {
				t.Fatalf("read %+v", got)
			}
		})
	}
	t.Run("no tool", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if _, err := toolfetch.New(toolfetch.Config{Scratch: t.TempDir()}).Versions(context.Background()); err == nil {
			t.Fatal("no error")
		}
	})
}

// fakePassword is made up, and assembled from parts so that no password-shaped
// text sits in the repository.
var fakePassword = strings.Join([]string{"p@s", "s=1&%"}, "")

// The mirror login goes to the Trivy runs that fetch a database, and to no other
// run: not Grype's, and not the one that reads Trivy's version.
//
// @spec DIST-UPD-030, DIST-UPD-023, DIST-SEC-006
func TestTheTrivyLoginIsGivenToTrivyDownloadsAlone(t *testing.T) {
	scratch := t.TempDir()
	cfg := toolfetch.Config{
		Scratch: scratch, TrivyUsername: "robot$ci", TrivyPassword: fakePassword,
		TrivyDBRepository: "registry.example.com/trivy-db:2", TrivyJavaDBRepository: "registry.example.com/trivy-java-db:1",
	}
	version := "echo 'Version: 1.2.3'\n"
	for _, name := range []string{snapshot.Trivy, snapshot.TrivyJava} {
		t.Run(name, func(t *testing.T) {
			s := install(t, recordCall, recordCall+"# another binary")
			if err := toolfetch.New(cfg).Fetch(context.Background(), name, t.TempDir()); err != nil {
				t.Fatal(err)
			}
			c := only(t, s)
			if c.env["TRIVY_USERNAME"] != "robot$ci" || c.env["TRIVY_PASSWORD"] != fakePassword {
				t.Errorf("Trivy was given %q and %q", c.env["TRIVY_USERNAME"], c.env["TRIVY_PASSWORD"])
			}
			for _, a := range c.args {
				if strings.Contains(a, "robot") || strings.Contains(a, fakePassword) {
					t.Errorf("the login is in an argument: %q", a)
				}
			}
		})
	}
	t.Run("Grype", func(t *testing.T) {
		s := install(t, recordCall, recordCall+"# another binary")
		if err := toolfetch.New(cfg).Fetch(context.Background(), snapshot.Grype, t.TempDir()); err != nil {
			t.Fatal(err)
		}
		for k, v := range only(t, s).env {
			if strings.HasPrefix(k, "TRIVY_") || strings.Contains(v, "robot") || strings.Contains(v, fakePassword) {
				t.Errorf("Grype was given %s", k)
			}
		}
	})
	t.Run("the version", func(t *testing.T) {
		s := install(t, version+recordCall, version+recordCall)
		if _, err := toolfetch.New(cfg).Versions(context.Background()); err != nil {
			t.Fatal(err)
		}
		for _, c := range s.calls(t) {
			for k := range c.env {
				if strings.HasPrefix(k, "TRIVY_") {
					t.Errorf("a version run was given %s", k)
				}
			}
		}
	})
	t.Run("no login", func(t *testing.T) {
		t.Setenv("TRIVY_USERNAME", "from-the-updaters-environment")
		t.Setenv("TRIVY_PASSWORD", "from-the-updaters-environment")
		s := install(t, recordCall, recordCall+"# another binary")
		plain := toolfetch.Config{Scratch: scratch}
		if err := toolfetch.New(plain).Fetch(context.Background(), snapshot.Trivy, t.TempDir()); err != nil {
			t.Fatal(err)
		}
		for k := range only(t, s).env {
			if strings.HasPrefix(k, "TRIVY_") {
				t.Errorf("Trivy was given %s with no login set", k)
			}
		}
	})
}

func digest(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// The tools are compared with their digests without being run, and the files
// that were compared are the ones run from then on.
//
// @spec DIST-UPD-034
func TestTheToolsAreComparedWithTheirDigestsAndThenRunByPath(t *testing.T) {
	s := install(t, recordCall, recordCall+"# another binary")
	grype, trivy := digest(t, filepath.Join(s.bin, "grype")), digest(t, filepath.Join(s.bin, "trivy"))

	t.Run("a binary that is not the one named", func(t *testing.T) {
		for setting, digests := range map[string][2]string{
			"WHALEWATCH_GRYPE_SHA256": {trivy, trivy},
			"WHALEWATCH_TRIVY_SHA256": {grype, strings.Repeat("0", 64)},
		} {
			err := toolfetch.New(toolfetch.Config{Scratch: t.TempDir()}).Verify(digests[0], digests[1])
			var wrong *toolfetch.DigestError
			if !errors.As(err, &wrong) || wrong.Setting != setting {
				t.Fatalf("%v, want a digest error naming %s", err, setting)
			}
		}
		if n := len(s.calls(t)); n != 0 {
			t.Fatalf("a tool was run %d times to be checked", n)
		}
	})
	t.Run("a tool that is not there", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		err := toolfetch.New(toolfetch.Config{Scratch: t.TempDir()}).Verify(grype, trivy)
		var wrong *toolfetch.DigestError
		if err == nil || errors.As(err, &wrong) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("the checked file is run whatever the search path becomes", func(t *testing.T) {
		f := toolfetch.New(toolfetch.Config{Scratch: t.TempDir()})
		if err := f.Verify(strings.ToUpper(grype), trivy); err != nil {
			t.Fatal(err)
		}
		// Another grype is put first on the search path.
		other := t.TempDir()
		if err := os.WriteFile(filepath.Join(other, "grype"), []byte("#!/bin/sh\nexit 7\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", other+":"+os.Getenv("PATH"))
		if err := f.Fetch(context.Background(), snapshot.Grype, t.TempDir()); err != nil {
			t.Fatalf("the fetch ran another binary: %v", err)
		}
		if n := len(s.calls(t)); n != 1 {
			t.Fatalf("the checked tool was run %d times, want 1", n)
		}
	})
}
