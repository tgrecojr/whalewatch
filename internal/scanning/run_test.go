package scanning

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/result"
)

var roomy = Limits{Time: 30 * time.Second, OutputBytes: 1 << 20}

const goodSyft = `{"schema": {"version": "16.1.13"}, "artifacts": []}`

// @spec SCAN-RUN-004, SCAN-RUN-005
func TestToolRunsWhereAndWithWhatTheCommandSays(t *testing.T) {
	cmd := fakeCommand(t, "report", "")
	cmd.args = []string{"one", "two words"}
	// The report is not a Syft document; only how the tool was run matters.
	execute(t.Context(), cmd, formatSyft, roomy)

	data, err := os.ReadFile(cmd.output)
	if err != nil {
		t.Fatal(err)
	}
	var seen struct {
		Cwd       string
		Env, Args []string
	}
	if err := json.Unmarshal(data, &seen); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(cmd.dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := filepath.EvalSymlinks(seen.Cwd); got != want {
		t.Errorf("ran in %q, want %q", seen.Cwd, cmd.dir)
	}
	if !slices.Equal(seen.Args, cmd.args) {
		t.Errorf("arguments %q", seen.Args)
	}
	for _, variable := range seen.Env {
		if !slices.Contains(cmd.env, variable) {
			// macOS adds one of its own to every process.
			if !strings.HasPrefix(variable, "__CF") {
				t.Errorf("unexpected variable %q", variable)
			}
		}
	}
}

// @spec SCAN-RUN-007, OBS-SAFE-008
func TestToolOutputStreamsGoNowhere(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = write, write
	got := execute(t.Context(), fakeCommand(t, "write", goodSyft), formatSyft, roomy)
	os.Stdout, os.Stderr = stdout, stderr
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	leaked, err := io.ReadAll(read)
	if err != nil {
		t.Fatal(err)
	}
	if got != causeNone {
		t.Errorf("cause %d, want success", got)
	}
	if len(leaked) != 0 {
		t.Errorf("the tool's streams reached the worker's: %q", leaked)
	}
}

// @spec SCAN-JUDGE-001
func TestJudgingARun(t *testing.T) {
	good := map[format]string{
		formatSyft:      goodSyft,
		formatCycloneDX: `{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": []}`,
		formatGrype:     `{"matches": [], "descriptor": {"name": "grype", "version": "0.122.1"}}`,
		formatTrivy:     `{"SchemaVersion": 2, "Trivy": {"Version": "0.77.0"}, "Results": []}`,
	}
	// The same documents declaring a format this build does not know.
	unknownVersion := map[format]string{
		formatSyft:      `{"schema": {"version": "17.0.0"}, "artifacts": []}`,
		formatCycloneDX: `{"bomFormat": "CycloneDX", "specVersion": "2.0", "components": []}`,
		formatGrype:     `{"matches": [], "descriptor": {"name": "grype", "version": "0.999.0"}}`,
		formatTrivy:     `{"SchemaVersion": 3, "Results": []}`,
	}
	for f, document := range good {
		t.Run(strconv.Itoa(int(f)), func(t *testing.T) {
			check := func(what, mode, content string, want cause) {
				t.Helper()
				if got := execute(t.Context(), fakeCommand(t, mode, content), f, roomy); got != want {
					t.Errorf("%s: cause %d, want %d", what, got, want)
				}
			}
			check("good output", "write", document, causeNone)
			check("non-zero exit with good output", "fail", document, causeExitNonZero)
			check("no output", "silent", "", causeOutputInvalid)
			check("empty output", "write", "", causeOutputInvalid)
			check("cut short", "write", document[:len(document)-4], causeOutputInvalid)
			check("followed by something else", "write", document+" {", causeOutputInvalid)
			check("not an object", "write", "null", causeOutputInvalid)
			check("no version declared", "write", "{}", causeOutputInvalid)
			check("unknown version", "write", unknownVersion[f], causeOutputInvalid)
			if f == formatTrivy {
				check("no release stated", "write", `{"SchemaVersion": 2, "Results": []}`, causeOutputInvalid)
				check("another release", "write", `{"SchemaVersion": 2, "Trivy": {"Version": "0.78.0"}}`, causeOutputInvalid)
				check("nothing found", "write", `{"SchemaVersion": 2, "Trivy": {"Version": "0.77.3"}}`, causeNone)
			}
			check("killed by a signal", "signal", "", causeKilled)
		})
	}
}

// @spec SCAN-JUDGE-001
func TestOutputOverTheLimitIsNotASuccess(t *testing.T) {
	limits := Limits{Time: roomy.Time, OutputBytes: int64(len(goodSyft)) - 1}
	got := execute(t.Context(), fakeCommand(t, "write", goodSyft), formatSyft, limits)
	if got != causeOutputTooLarge {
		t.Errorf("cause %d, want too large", got)
	}
}

// @spec SCAN-JUDGE-001
func TestToolThatCannotStart(t *testing.T) {
	cmd := fakeCommand(t, "silent", "")
	cmd.path += "-absent"
	if got := execute(t.Context(), cmd, formatSyft, roomy); got != causeUnavailable {
		t.Errorf("cause %d, want unavailable", got)
	}
}

// timed runs a command and fails the test if the run is not cut off promptly.
func timed(t *testing.T, ctx context.Context, cmd command, limits Limits) cause {
	t.Helper()
	start := time.Now()
	got := execute(ctx, cmd, formatSyft, limits)
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Errorf("the run took %v", elapsed)
	}
	return got
}

// @spec SCAN-RUN-010
func TestToolIsKilledWhenItsOutputGrowsTooLarge(t *testing.T) {
	limits := Limits{Time: 45 * time.Second, OutputBytes: 64 << 10}
	cmd := fakeCommand(t, "flood", "")
	if got := timed(t, t.Context(), cmd, limits); got != causeOutputTooLarge {
		t.Errorf("cause %d, want too large", got)
	}
}

// @spec SCAN-RUN-008, SCAN-JUDGE-002
func TestWhichTimeLimitRanOut(t *testing.T) {
	short := Limits{Time: 300 * time.Millisecond, OutputBytes: roomy.OutputBytes}

	if got := timed(t, t.Context(), fakeCommand(t, "hang", ""), short); got != causeStepTimeout {
		t.Errorf("step limit: cause %d", got)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if got := timed(t, ctx, fakeCommand(t, "hang", ""), roomy); got != causeScanTimeout {
		t.Errorf("scan deadline: cause %d", got)
	}
}

// @spec SCAN-RUN-008
func TestNoToolStartsAfterTheScanDeadline(t *testing.T) {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	cmd := fakeCommand(t, "write", goodSyft)
	if got := execute(ctx, cmd, formatSyft, roomy); got != causeScanTimeout {
		t.Errorf("cause %d, want scan timeout", got)
	}
	if _, err := os.Stat(cmd.output); !errors.Is(err, os.ErrNotExist) {
		t.Error("the tool ran")
	}
}

// @spec SCAN-RUN-008
func TestTimeoutKillsTheWholeProcessGroup(t *testing.T) {
	cmd := fakeCommand(t, "child", "")
	limits := Limits{Time: 2 * time.Second, OutputBytes: roomy.OutputBytes}
	if got := timed(t, t.Context(), cmd, limits); got != causeStepTimeout {
		t.Fatalf("cause %d, want step timeout", got)
	}
	data, err := os.ReadFile(cmd.output)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("the tool's own child outlived it")
		}
	}
}

var failures = []cause{
	causeUnavailable, causeExitNonZero, causeKilled, causeStepTimeout,
	causeScanTimeout, causeOutputTooLarge, causeOutputInvalid,
}

// @spec SCAN-JUDGE-002, SCAN-JUDGE-003
func TestAdapterStatus(t *testing.T) {
	for _, c := range append([]cause{causeNone}, failures...) {
		wantStatus, wantScope := result.StatusFailed, result.TimeoutScope("")
		switch c {
		case causeNone:
			wantStatus = result.StatusSucceeded
		case causeStepTimeout:
			wantStatus, wantScope = result.StatusTimedOut, result.TimeoutAdapter
		case causeScanTimeout:
			wantStatus, wantScope = result.StatusTimedOut, result.TimeoutScan
		}
		status, scope, _ := adapterOutcome(c)
		if status != wantStatus || scope != wantScope {
			t.Errorf("cause %d: %q %q, want %q %q", c, status, scope, wantStatus, wantScope)
		}
	}
}

// @spec SCAN-JUDGE-003
func TestCatalogerStatusHasNoTimeout(t *testing.T) {
	if got := catalogerStatus(causeNone); got != result.StatusSucceeded {
		t.Errorf("success: %q", got)
	}
	for _, c := range failures {
		if got := catalogerStatus(c); got != result.StatusFailed {
			t.Errorf("cause %d: %q, want FAILED", c, got)
		}
	}
}

// The detail is chosen from the cause alone, so nothing a tool says can reach it.
//
// @spec SCAN-JUDGE-004
func TestDetailNamesTheCause(t *testing.T) {
	seen := map[string]cause{}
	for _, c := range failures {
		_, _, detail := adapterOutcome(c)
		if detail == "" {
			t.Errorf("cause %d has no detail", c)
		}
		if other, dup := seen[detail]; dup {
			t.Errorf("causes %d and %d share the detail %q", other, c, detail)
		}
		seen[detail] = c
		if strings.Contains(detail, toolNoise) {
			t.Errorf("detail holds tool output: %q", detail)
		}
	}
}
