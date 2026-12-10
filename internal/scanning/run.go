package scanning

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
)

// cause says why a tool run did not succeed.
type cause int

const (
	causeNone cause = iota
	causeUnavailable
	causeExitNonZero
	causeKilled
	causeStepTimeout
	causeScanTimeout
	causeOutputTooLarge
	causeOutputInvalid
	// The causes below are not a tool run's.
	causeNoEvidence
	causePanicked
	causeDatabaseUnreadable
	causeImageUnreadable
	causeInternal
)

// format is the kind of document a tool run is expected to produce.
type format int

const (
	formatSyft format = iota
	formatCycloneDX
	formatGrype
	formatTrivy
)

// The format versions this build reads. Grype declares no format version, so its
// minor version stands for one.
const (
	syftSchemaMajor    = "16."
	cycloneDXVersion   = "1.7"
	grypeMinorVersion  = "0.122."
	trivySchemaVersion = 2
	trivyMinorVersion  = "0.77."
)

const (
	// outputPoll is how often a running tool's output size is checked.
	outputPoll = 20 * time.Millisecond
	// pipeWait bounds the wait for a stream a stray process still holds.
	pipeWait = 2 * time.Second
)

// execute runs a command and judges the run. The context carries the scan
// deadline; limits bound this step.
//
// @spec SCAN-RUN-007, SCAN-RUN-008, SCAN-RUN-010, SCAN-JUDGE-001, OBS-SAFE-008, OBS-SAFE-010
func execute(ctx context.Context, c command, f format, limits Limits) cause {
	if ctx.Err() != nil {
		return causeScanTimeout
	}
	stepCtx, cancel := context.WithTimeout(ctx, limits.Time)
	defer cancel()

	cmd := exec.CommandContext(stepCtx, c.path, c.args...)
	// A nil environment would mean inheriting the worker's.
	cmd.Env = append([]string{}, c.env...)
	cmd.Dir = c.dir
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = pipeWait

	if err := cmd.Start(); err != nil {
		if ctx.Err() != nil {
			return causeScanTimeout
		}
		return causeUnavailable
	}
	var tooLarge atomic.Bool
	done := make(chan struct{})
	go func() {
		defer func() {
			if recover() != nil {
				c.log.Panicked(logging.InternalErrorEvent{Site: "scanning.watch_output"})
				cancel() // the output can no longer be watched, so the tool is stopped
			}
		}()
		ticker := time.NewTicker(outputPoll)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if outputSize(c.output) > limits.OutputBytes {
					tooLarge.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	err := cmd.Wait()
	close(done)
	// Whatever the tool left running goes with it.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)

	exited := cmd.ProcessState != nil && cmd.ProcessState.Success()
	switch {
	case tooLarge.Load() || outputSize(c.output) > limits.OutputBytes:
		return causeOutputTooLarge
	case err == nil || (exited && errors.Is(err, exec.ErrWaitDelay)):
		return judgeOutput(c.output, f)
	case ctx.Err() != nil:
		return causeScanTimeout
	case errors.Is(stepCtx.Err(), context.DeadlineExceeded):
		return causeStepTimeout
	case cmd.ProcessState != nil && cmd.ProcessState.ExitCode() < 0:
		return causeKilled
	default:
		return causeExitNonZero
	}
}

// outputSize is 0 while the tool has written no file.
func outputSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

// judgeOutput requires one complete document of a version this build reads. A
// successful exit alone says nothing: tools exit 0 having written nothing.
func judgeOutput(path string, f format) cause {
	data, err := os.ReadFile(path)
	if err != nil {
		return causeOutputInvalid
	}
	var head struct {
		Schema        struct{ Version string }
		BOMFormat     string
		SpecVersion   string
		Descriptor    struct{ Name, Version string }
		SchemaVersion any
		Trivy         struct{ Version string }
	}
	// Unmarshal rejects a truncated document and anything following it.
	if err := json.Unmarshal(data, &head); err != nil {
		return causeOutputInvalid
	}
	var understood bool
	switch f {
	case formatSyft:
		understood = strings.HasPrefix(head.Schema.Version, syftSchemaMajor)
	case formatCycloneDX:
		understood = head.BOMFormat == "CycloneDX" && head.SpecVersion == cycloneDXVersion
	case formatGrype:
		understood = head.Descriptor.Name == "grype" && strings.HasPrefix(head.Descriptor.Version, grypeMinorVersion)
	case formatTrivy:
		understood = head.SchemaVersion == float64(trivySchemaVersion) && strings.HasPrefix(head.Trivy.Version, trivyMinorVersion)
	}
	if !understood {
		return causeOutputInvalid
	}
	return causeNone
}

// details are fixed text, so that nothing a tool says reaches a report.
var details = map[cause]string{
	causeUnavailable:    "the tool could not be started",
	causeExitNonZero:    "the tool exited with an error",
	causeKilled:         "the tool was killed",
	causeStepTimeout:    "the tool exceeded its time limit",
	causeScanTimeout:    "the scan ran out of time",
	causeOutputTooLarge: "the tool's output exceeded its size limit",
	causeOutputInvalid:  "the tool's output was missing or unreadable",

	causeNoEvidence: "the tool's output does not show what it read",
	causePanicked:   "the step failed unexpectedly",

	causeDatabaseUnreadable: "the vulnerability database could not be read",
	causeImageUnreadable:    "the image could not be read",
	causeInternal:           "the scan could not be prepared",
}

// adapterOutcome is what an adapter report says about a run.
//
// @spec SCAN-JUDGE-002, SCAN-JUDGE-003, SCAN-JUDGE-004
func adapterOutcome(c cause) (status result.Status, scope result.TimeoutScope, detail string) {
	switch c {
	case causeNone:
		return result.StatusSucceeded, "", ""
	case causeStepTimeout:
		return result.StatusTimedOut, result.TimeoutAdapter, details[c]
	case causeScanTimeout:
		return result.StatusTimedOut, result.TimeoutScan, details[c]
	default:
		return result.StatusFailed, "", details[c]
	}
}

// catalogerStatus is what the cataloger report says about a run.
//
// @spec SCAN-JUDGE-003
func catalogerStatus(c cause) result.Status {
	if c == causeNone {
		return result.StatusSucceeded
	}
	return result.StatusFailed
}
