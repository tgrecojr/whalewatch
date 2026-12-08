package logging_test

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// gate is a writer that accepts nothing until it is opened.
type gate struct {
	open chan struct{}
	out  buffer
}

func (g *gate) Write(p []byte) (int, error) {
	<-g.open
	return g.out.Write(p)
}

// @spec OBS-RUN-001
func TestBackedUpOutputMakesTheWriterWait(t *testing.T) {
	g := &gate{open: make(chan struct{})}
	log := logging.New(logging.Config{Out: g, Service: logging.ServiceWorker})
	returned := make(chan struct{})
	go func() {
		log.ServiceStarted()
		close(returned)
	}()
	select {
	case <-returned:
		t.Error("the call returned while the output could not accept the line")
	case <-time.After(100 * time.Millisecond):
	}
	close(g.open)
	<-returned
	if n := len(lines(t, g.out.String())); n != 1 {
		t.Errorf("want the line kept, got %d lines", n)
	}
}

type failing struct{ calls int }

func (f *failing) Write([]byte) (int, error) {
	f.calls++
	return 0, errors.New("disk full")
}

// @spec OBS-RUN-002
func TestWriteErrorsAreSwallowed(t *testing.T) {
	out := &failing{}
	log := logging.New(logging.Config{Out: out, Service: logging.ServiceWorker})
	log.ServiceStarted()
	log.ServiceStarted()
	if out.calls != 2 {
		t.Errorf("want 2 attempted writes, got %d", out.calls)
	}
}

// exclusive records whether two writes were ever in progress at once.
type exclusive struct {
	busy    atomic.Bool
	overlap atomic.Bool
	out     buffer
}

func (e *exclusive) Write(p []byte) (int, error) {
	if !e.busy.CompareAndSwap(false, true) {
		e.overlap.Store(true)
	}
	time.Sleep(10 * time.Microsecond)
	n, err := e.out.Write(p)
	e.busy.Store(false)
	return n, err
}

// @spec OBS-LINE-001
func TestConcurrentLinesDoNotInterleave(t *testing.T) {
	out := &exclusive{}
	log := logging.New(logging.Config{Out: out, Service: logging.ServiceWorker})
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(log.ServiceStarted)
	}
	wg.Wait()
	if out.overlap.Load() {
		t.Error("two lines were being written at once")
	}
	if n := len(lines(t, out.out.String())); n != 200 {
		t.Errorf("want 200 lines, got %d", n)
	}
}

// torn writes only the start of the first line.
type torn struct {
	calls int
	out   buffer
}

func (w *torn) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == 1 {
		n, _ := w.out.Write(p[:20])
		return n, errors.New("disk full")
	}
	return w.out.Write(p)
}

// @spec OBS-RUN-004
func TestTornLineDoesNotSpoilTheNext(t *testing.T) {
	out := &torn{}
	log := logging.New(logging.Config{Out: out, Service: logging.ServiceWorker})
	log.ServiceStarted()
	log.ServiceStarted()
	log.ServiceStarted()
	all := strings.Split(strings.TrimSuffix(out.out.String(), "\n"), "\n")
	if len(all) != 3 {
		t.Fatalf("want the torn line and two more, got %q", all)
	}
	lines(t, strings.Join(all[1:], "\n")+"\n")
}

type spy struct{ writes int }

func (s *spy) Write(p []byte) (int, error) {
	s.writes++
	return os.Stdout.Write(p)
}

// A child process logs to a standard output nobody is reading any more.
//
// @spec OBS-RUN-003
func TestClosedStandardOutputDoesNotEndTheProcess(t *testing.T) {
	if os.Getenv("LOGGING_BROKEN_PIPE_CHILD") == "1" {
		out := &spy{}
		log := logging.New(logging.Config{Out: out, Service: logging.ServiceWorker})
		_, _ = io.ReadAll(os.Stdin) // returns once the parent has closed our output
		log.ServiceStarted()
		if out.writes == 0 {
			os.Exit(3)
		}
		os.Exit(0)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestClosedStandardOutputDoesNotEndTheProcess$")
	cmd.Env = append(os.Environ(), "LOGGING_BROKEN_PIPE_CHILD=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := stdout.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("the child did not survive: %v", err)
	}
}
