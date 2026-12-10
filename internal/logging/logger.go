// Package logging is the one way whalewatch components write logs. Its events,
// fields, and rules are defined in docs/intent/observability.
package logging

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// Service names the component writing a line.
type Service string

// Services.
const (
	ServiceAPI       Service = "api"
	ServiceWorker    Service = "worker"
	ServiceDBUpdater Service = "db-updater"
	ServiceDBSync    Service = "db-sync"
	ServiceMigrate   Service = "migrate"
)

const (
	logSchema = 1
	// timeFormat is RFC 3339 keeping all nine digits of the nanoseconds.
	timeFormat = "2006-01-02T15:04:05.000000000Z07:00"
	unknown    = "unknown"
)

type level string

const (
	levelInfo  level = "info"
	levelWarn  level = "warn"
	levelError level = "error"
)

// Config sets the values every line carries.
type Config struct {
	Out      io.Writer // standard output when nil
	Service  Service
	Version  string
	Instance string
	Now      func() time.Time // time.Now when nil
}

// Logger writes catalog events. It is safe for concurrent use.
type Logger struct {
	config Config
	mu     sync.Mutex // one line at a time
	torn   bool       // the last line was only partly written
}

// New returns a Logger. It also keeps a closed output pipe from ending the
// process.
//
// @spec OBS-RUN-003
func New(c Config) *Logger {
	if c.Out == nil {
		c.Out = os.Stdout
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	IgnoreBrokenPipe()
	return &Logger{config: c}
}

// IgnoreBrokenPipe keeps a closed standard output from ending the process:
// writes to it return an error instead.
func IgnoreBrokenPipe() { signal.Ignore(syscall.SIGPIPE) }

// line is one log entry, with fields kept in the order they are added.
type line struct{ buf bytes.Buffer }

// add appends a field. Only the typed methods below call it, so every value is a
// string, number, or boolean.
//
// @spec OBS-LINE-002
func (l *line) add(key string, value any) {
	if l.buf.Len() > 0 {
		l.buf.WriteByte(',')
	}
	encode := json.NewEncoder(&l.buf)
	encode.SetEscapeHTML(false)
	// Strings, integers, and booleans always encode.
	_ = encode.Encode(key)
	l.buf.Truncate(l.buf.Len() - 1)
	l.buf.WriteByte(':')
	_ = encode.Encode(value)
	l.buf.Truncate(l.buf.Len() - 1)
}

func (l *line) number(key string, value int) { l.add(key, value) }

func (l *line) boolean(key string, value bool) { l.add(key, value) }

func (l *line) duration(key string, value time.Duration) { l.add(key, value.Milliseconds()) }

// optionalDuration leaves out a duration that does not apply.
func (l *line) optionalDuration(key string, value *time.Duration) {
	if value != nil {
		l.duration(key, *value)
	}
}

// required writes a string, or "unknown" when there is none.
//
// @spec OBS-LINE-006
func (l *line) required(key, value string) {
	if value == "" {
		value = unknown
	}
	l.add(key, truncate(value, maxValue))
}

// optional leaves out a string that has no value.
//
// @spec OBS-LINE-005
func (l *line) optional(key, value string) {
	if value != "" {
		l.add(key, truncate(value, maxValue))
	}
}

// emit writes one line. The write is synchronous, so a backed-up output makes the
// caller wait, and a failed write is ignored.
//
// @spec OBS-LINE-001, OBS-LINE-003, OBS-LINE-004, OBS-RUN-001, OBS-RUN-002, OBS-RUN-004
func (l *Logger) emit(at level, event string, fields func(*line)) {
	if l == nil {
		return // a component given no logger logs nothing
	}
	entry := &line{}
	entry.add("ts", l.config.Now().UTC().Format(timeFormat))
	entry.add("level", string(at))
	entry.add("event", event)
	entry.number("log_schema", logSchema)
	entry.required("service", string(l.config.Service))
	entry.required("version", l.config.Version)
	entry.required("instance", l.config.Instance)
	if fields != nil {
		fields(entry)
	}
	out := append([]byte{'{'}, entry.buf.Bytes()...)
	out = append(out, '}', '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.torn {
		out = append([]byte{'\n'}, out...)
	}
	n, _ := l.config.Out.Write(out)
	switch {
	case n >= len(out):
		l.torn = false
	case n > 0:
		l.torn = out[n-1] != '\n'
	}
}
