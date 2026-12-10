package confine

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

// The test binary is its own launcher, as the worker is.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == Flag {
		os.Exit(Main(os.Args[2:]))
	}
	code := m.Run()
	cleanUp()
	os.Exit(code)
}

// What Check says is what Wrap does: a tool is given a command only where it
// can be confined.
//
// @spec SCAN-CONF-001, SCAN-CONF-005, SCAN-CONF-006
func TestWrapGivesTheLaunchersCommandOnlyWhereToolsCanBeConfined(t *testing.T) {
	launcher, err := New()
	if err != nil {
		t.Fatal(err)
	}
	allow := Confinement{Execute: "/tools/grype", ReadOnly: []string{"/in/sbom.json", "/db"}, ReadWrite: []string{"/scratch/run-1"}}
	path, args, err := launcher.Wrap("/tools/grype", []string{"sbom:/in/sbom.json", "-o", "json"}, allow)

	if check := launcher.Check(); check != nil {
		if !errors.Is(check, ErrUnavailable) {
			t.Errorf("Check: %v, which is not ErrUnavailable", check)
		}
		if !errors.Is(err, ErrUnavailable) || path != "" || args != nil {
			t.Errorf("Wrap gave %q %q (%v) where tools cannot be confined", path, args, err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if path != self {
		t.Errorf("the command is %q, not this program, %q", path, self)
	}
	if len(args) != 6 || args[0] != Flag || !reflect.DeepEqual(args[2:], []string{"/tools/grype", "sbom:/in/sbom.json", "-o", "json"}) {
		t.Fatalf("arguments %q", args)
	}
	var passed Confinement
	if err := json.Unmarshal([]byte(args[1]), &passed); err != nil || !reflect.DeepEqual(passed, allow) {
		t.Errorf("the launcher is told %s (%v), want %+v", args[1], err, allow)
	}
}

// A launcher that cannot confine itself ends without running anything.
//
// @spec SCAN-CONF-006
func TestLauncherRunsNothingItCannotConfine(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	rules := func(allow Confinement) string {
		data, err := json.Marshal(allow)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	touch := []string{"/bin/sh", "-c", `: > "$0"`, ran}
	cases := map[string][]string{
		"nothing to run":           {},
		"no tool":                  {rules(Confinement{Execute: "/bin/sh", ReadWrite: []string{dir}})},
		"rules that are not rules": append([]string{"not rules"}, touch...),
		"a binary that is not there": append([]string{rules(Confinement{
			Execute: filepath.Join(dir, "absent"), ReadWrite: []string{dir}})}, touch...),
		"a directory that is not there": append([]string{rules(Confinement{
			Execute: "/bin/sh", ReadWrite: []string{filepath.Join(dir, "absent")}})}, touch...),
	}
	if (&Launcher{}).Check() != nil {
		// Without Landlock, nothing can be confined, so nothing is run.
		cases["rules that cannot be applied here"] = append([]string{rules(Confinement{
			Execute: "/bin/sh", ReadOnly: []string{"/"}, ReadWrite: []string{dir}})}, touch...)
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(self, append([]string{Flag}, args...)...) //nolint:gosec // this test binary
			var exit *exec.ExitError
			if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != FailedExit {
				t.Errorf("the launcher ended with %v, want exit code %d", err, FailedExit)
			}
			if _, err := os.Stat(ran); err == nil {
				t.Error("the tool ran")
			}
		})
	}
}
