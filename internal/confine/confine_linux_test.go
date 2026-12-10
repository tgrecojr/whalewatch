package confine

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	ll "github.com/landlock-lsm/go-landlock/landlock/syscall"
)

var probe struct {
	once sync.Once
	dir  string
	path string
	err  error
}

func cleanUp() {
	if probe.dir != "" {
		_ = os.RemoveAll(probe.dir)
	}
}

// probeTool builds the stand-in tool: one static file, as the real tools are.
func probeTool(t *testing.T) string {
	t.Helper()
	probe.once.Do(func() {
		if probe.dir, probe.err = os.MkdirTemp("", "confine-probe-"); probe.err != nil {
			return
		}
		probe.path = filepath.Join(probe.dir, "probe")
		build := exec.Command("go", "build", "-buildvcs=false", "-o", probe.path, "./testdata/probe")
		build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=")
		if out, err := build.CombinedOutput(); err != nil {
			probe.err = &buildError{err, out}
		}
	})
	if probe.err != nil {
		t.Fatal(probe.err)
	}
	return probe.path
}

type buildError struct {
	err error
	out []byte
}

func (e *buildError) Error() string { return e.err.Error() + ": " + string(e.out) }

// requireVariable, when set, makes a kernel that cannot confine a failure and
// not a skip. CI sets it, so that confinement is never left unproven by a
// runner that cannot confine.
const requireVariable = "WHALEWATCH_REQUIRE_CONFINEMENT"

// needsLandlock skips a test where the kernel cannot confine anything, as on a
// developer's machine with an old kernel, unless confinement is required. A
// worker there is never ready.
//
// @spec DEPLOY-CI-003
func needsLandlock(t *testing.T) *Launcher {
	t.Helper()
	launcher, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := launcher.Check(); err != nil {
		if os.Getenv(requireVariable) != "" {
			t.Fatalf("this kernel cannot confine a tool, and %s is set: %v", requireVariable, err)
		}
		t.Skipf("this kernel cannot confine a tool: %v", err)
	}
	return launcher
}

// outcomes runs the probe and gives what it said of each thing it tried.
func outcomes(t *testing.T, cmd *exec.Cmd) map[string]string {
	t.Helper()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("the probe did not run: %v: %s", err, stderr.String())
	}
	got := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		tried, said, _ := strings.Cut(scanner.Text(), " ")
		got[tried] = said
	}
	return got
}

func confined(t *testing.T, launcher *Launcher, allow Confinement, tries ...string) map[string]string {
	t.Helper()
	tool := probeTool(t)
	allow.Execute = tool
	path, args, err := launcher.Wrap(tool, tries, allow)
	if err != nil {
		t.Fatal(err)
	}
	return outcomes(t, exec.Command(path, args...)) //nolint:gosec // this test binary
}

func unconfined(t *testing.T, tries ...string) map[string]string {
	t.Helper()
	return outcomes(t, exec.Command(probeTool(t), tries...)) //nolint:gosec // built by this test
}

func expect(t *testing.T, got map[string]string, want map[string]string) {
	t.Helper()
	for tried, outcome := range want {
		if got[tried] != outcome {
			t.Errorf("%s: %q, want %q", tried, got[tried], outcome)
		}
	}
}

func write(t *testing.T, path string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A confined tool reaches what its run was given and nothing else on the file
// system: not another scan's files, not the worker's environment.
//
// @spec SCAN-CONF-001, SCAN-CONF-002
func TestConfinedToolReachesOnlyWhatItsRunIsGiven(t *testing.T) {
	launcher := needsLandlock(t)
	given, work, other := t.TempDir(), t.TempDir(), t.TempDir()
	input := write(t, filepath.Join(given, "input"))
	single := write(t, filepath.Join(other, "single"))
	secret := write(t, filepath.Join(other, "secret"))
	if err := os.Mkdir(filepath.Join(work, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	parent := "/proc/" + strconv.Itoa(os.Getpid()) + "/environ"

	tries := map[string]string{
		// What the run was given.
		"read=" + input:                                 "ok",
		"list=" + given:                                 "ok",
		"read=" + single:                                "ok",
		"write=" + filepath.Join(work, "output"):        "ok",
		"write=" + filepath.Join(work, "sub", "output"): "ok",
		"read=" + filepath.Join(work, "output"):         "ok",
		"remove=" + filepath.Join(work, "output"):       "ok",
		"read=" + probeTool(t):                          "ok",
		// What it was given to read, it cannot change.
		"write=" + input:                       "denied",
		"write=" + filepath.Join(given, "new"): "denied",
		"remove=" + input:                      "denied",
		"write=" + single:                      "denied",
		// Everything else.
		"read=" + secret:                        "denied",
		"list=" + other:                         "denied",
		"write=" + filepath.Join(other, "new"):  "denied",
		"remove=" + secret:                      "denied",
		"read=/proc/self/environ":               "denied",
		"read=" + parent:                        "denied",
		"list=/proc":                            "denied",
		"list=/":                                "denied",
		"read=/etc/hostname":                    "denied",
		"list=" + os.TempDir():                  "denied",
		"exec=/bin/sh":                          "denied",
		"exec=" + filepath.Join(work, "output"): "denied",
	}
	// The same things are within an unconfined process's reach, so a denial
	// below is the confinement's.
	control := unconfined(t, "read="+secret, "read=/proc/self/environ", "read="+parent, "list=/", "exec=/bin/sh")
	for tried, outcome := range control {
		if outcome != "ok" {
			t.Fatalf("unconfined, %s: %q", tried, outcome)
		}
	}

	// Order matters to the probe: the output is written before it is read.
	ordered := []string{
		"read=" + input, "list=" + given, "read=" + single,
		"write=" + filepath.Join(work, "output"), "write=" + filepath.Join(work, "sub", "output"),
		"read=" + filepath.Join(work, "output"), "exec=" + filepath.Join(work, "output"),
		"remove=" + filepath.Join(work, "output"), "read=" + probeTool(t),
	}
	for tried := range tries {
		if !contains(ordered, tried) {
			ordered = append(ordered, tried)
		}
	}
	got := confined(t, launcher, Confinement{
		ReadOnly:  []string{given, single, filepath.Join(given, "absent")},
		ReadWrite: []string{work},
	}, ordered...)
	expect(t, got, tries)

	for _, path := range []string{filepath.Join(given, "new"), filepath.Join(other, "new")} {
		if _, err := os.Stat(path); err == nil {
			t.Errorf("%s was written", path)
		}
	}
	for _, path := range []string{input, secret, single} {
		if content, err := os.ReadFile(path); err != nil || string(content) != "x" {
			t.Errorf("%s was changed: %q %v", path, content, err)
		}
	}
}

func contains(list []string, s string) bool {
	for _, entry := range list {
		if entry == s {
			return true
		}
	}
	return false
}

// @spec SCAN-CONF-003
func TestConfinedToolHasNoTCP(t *testing.T) {
	launcher := needsLandlock(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	connect, listen := "connect="+listener.Addr().String(), "listen=127.0.0.1:0"

	expect(t, unconfined(t, connect, listen), map[string]string{connect: "ok", listen: "ok"})
	got := confined(t, launcher, Confinement{ReadWrite: []string{t.TempDir()}}, connect, listen)
	expect(t, got, map[string]string{connect: "denied", listen: "denied"})
}

// A tool is refused every socket, whatever the kernel's Landlock can deny: the
// kinds Landlock's TCP rules leave open are Multipath TCP, which Go asks for by
// default where the kernel has it, UDP before ABI 10, and Unix sockets.
//
// @spec SCAN-CONF-008
func TestConfinedToolHasNoSocketOfAnyKind(t *testing.T) {
	launcher := needsLandlock(t)
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	given := t.TempDir()
	udp, unix, mptcp := "udp="+conn.LocalAddr().String(), "unix="+filepath.Join(given, "s"), "mptcp="

	free := unconfined(t, udp, "unix="+filepath.Join(t.TempDir(), "s"))
	for tried, outcome := range free {
		if outcome != "ok" {
			t.Fatalf("unconfined, %s: %q", tried, outcome)
		}
	}
	got := confined(t, launcher, Confinement{ReadWrite: []string{given}}, udp, unix, mptcp)
	expect(t, got, map[string]string{udp: "denied", unix: "denied", mptcp: "denied"})
}

// What later kernels can deny is denied where the kernel is a later one.
//
// @spec SCAN-CONF-007
func TestLaterKernelsDenyMore(t *testing.T) {
	launcher := needsLandlock(t)
	abi, err := ll.LandlockGetABIVersion()
	if err != nil {
		t.Fatal(err)
	}
	if abi < 6 {
		t.Skipf("this kernel offers Landlock ABI %d, which denies nothing beyond ABI %d", abi, MinimumABI)
	}
	want := map[string]string{}
	// From ABI 6, a signal to a process outside the confinement.
	signal := "signal=" + strconv.Itoa(os.Getpid())
	want[signal] = "denied"
	tries := []string{signal}
	for tried, outcome := range unconfined(t, tries...) {
		if outcome != "ok" {
			t.Fatalf("unconfined, %s: %q", tried, outcome)
		}
	}
	expect(t, confined(t, launcher, Confinement{ReadWrite: []string{t.TempDir()}}, tries...), want)
}
