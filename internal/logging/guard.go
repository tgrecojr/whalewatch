package logging

import (
	"context"
	"log"
	"log/slog"
)

// libraryLog records that something wrote to a standard logger. The message is
// discarded because nothing is known about what it holds.
func (l *Logger) libraryLog() {
	l.InternalError(InternalErrorEvent{ErrorCode: ErrorLibraryLog})
}

// discarding is a slog handler that keeps no part of a record.
type discarding struct{ logger *Logger }

func (d discarding) Enabled(_ context.Context, at slog.Level) bool { return at >= slog.LevelInfo }

func (d discarding) Handle(context.Context, slog.Record) error {
	d.logger.libraryLog()
	return nil
}

func (d discarding) WithAttrs([]slog.Attr) slog.Handler { return d }

func (d discarding) WithGroup(string) slog.Handler { return d }

// CaptureStandardLoggers redirects the Go default loggers, both log and
// log/slog, into l.
//
// @spec OBS-SAFE-009
func (l *Logger) CaptureStandardLoggers() {
	slog.SetDefault(slog.New(discarding{l}))
}

type libraryWriter struct{ logger *Logger }

func (w libraryWriter) Write(p []byte) (int, error) {
	w.logger.libraryLog()
	return len(p), nil
}

// ServerErrorLog returns the logger to give an HTTP server.
//
// @spec OBS-SAFE-009
func (l *Logger) ServerErrorLog() *log.Logger { return log.New(libraryWriter{l}, "", 0) }

// Go runs f in a goroutine whose panics are recovered and logged without the
// panic value.
//
// @spec OBS-SAFE-010
func (l *Logger) Go(f func()) {
	go func() {
		defer func() {
			if recover() != nil {
				l.InternalError(InternalErrorEvent{ErrorCode: ErrorPanic})
			}
		}()
		f()
	}()
}
