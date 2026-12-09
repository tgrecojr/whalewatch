package snapshottest

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
)

// Log collects what a logger writes.
type Log struct {
	mu sync.Mutex
	b  bytes.Buffer
}

// Write implements io.Writer.
func (l *Log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// Text is everything written.
func (l *Log) Text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Events are the lines written, decoded, in order.
func (l *Log) Events(t testing.TB) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(l.Text()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("a log line is not JSON: %q", line)
		}
		out = append(out, m)
	}
	return out
}

// Named are the lines of one event.
func (l *Log) Named(t testing.TB, event string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, m := range l.Events(t) {
		if m["event"] == event {
			out = append(out, m)
		}
	}
	return out
}

// NewLog makes a logger for a service and the buffer it writes to.
func NewLog(service logging.Service) (*logging.Logger, *Log) {
	out := &Log{}
	return logging.New(logging.Config{
		Out: out, Service: service, Version: "test", Instance: "test-1",
		Now: func() time.Time { return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) },
	}), out
}
