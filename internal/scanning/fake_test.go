package scanning

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/confine"
	"time"
)

// The test binary stands in for the tools: with fakeMode set it behaves as a
// tool would, well or badly, instead of running tests.
const (
	fakeMode    = "FAKE_TOOL_MODE"
	fakeOutput  = "FAKE_TOOL_OUTPUT"
	fakeContent = "FAKE_TOOL_CONTENT"
	toolNoise   = "tool-said-this"
)

func TestMain(m *testing.M) {
	// The test binary is the launcher of the tools it confines, as the worker is.
	if len(os.Args) > 1 && os.Args[1] == confine.Flag {
		os.Exit(confine.Main(os.Args[2:]))
	}
	if mode := os.Getenv(fakeMode); mode != "" {
		os.Exit(fakeTool(mode))
	}
	os.Exit(m.Run())
}

func fakeTool(mode string) int {
	output := os.Getenv(fakeOutput)
	write := func(content string) {
		if err := os.WriteFile(output, []byte(content), 0o600); err != nil {
			panic(err)
		}
	}
	fmt.Println(toolNoise)
	fmt.Fprintln(os.Stderr, toolNoise)
	switch mode {
	case "write":
		write(os.Getenv(fakeContent))
	case "report":
		cwd, _ := os.Getwd()
		data, _ := json.Marshal(map[string]any{"cwd": cwd, "env": os.Environ(), "args": os.Args[1:]})
		write(string(data))
	case "fail":
		write(os.Getenv(fakeContent))
		return 1
	case "silent":
	case "signal":
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		time.Sleep(time.Minute)
	case "hang":
		time.Sleep(time.Minute)
	case "child":
		// Start a process of its own, record its ID, then hang.
		child := exec.Command(os.Args[0])
		child.Env = []string{fakeMode + "=hang", fakeOutput + "=" + output}
		if err := child.Start(); err != nil {
			panic(err)
		}
		write(strconv.Itoa(child.Process.Pid))
		time.Sleep(time.Minute)
	case "flood":
		file, err := os.Create(output)
		if err != nil {
			panic(err)
		}
		block := []byte(strings.Repeat("x", 4096))
		for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); {
			_, _ = file.Write(block)
			time.Sleep(time.Millisecond)
		}
	}
	return 0
}

// fakeCommand is a command that runs the fake tool in the given mode.
func fakeCommand(t *testing.T, mode, content string) command {
	t.Helper()
	dir := t.TempDir()
	output := dir + "/output"
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return command{
		path: self,
		// Under -race a program pauses for a second as it exits unless told not to.
		env: []string{"GORACE=atexit_sleep_ms=0",
			fakeMode + "=" + mode, fakeOutput + "=" + output, fakeContent + "=" + content},
		dir:    dir,
		output: output,
	}
}
