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

// Start is how every program makes its logger: New, and the Go default loggers
// redirected into it, so that nothing a library writes to them reaches the
// output as it is.
//
// @spec OBS-SAFE-013
func Start(c Config) *Logger {
	l := New(c)
	l.CaptureStandardLoggers()
	return l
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

// Go runs f in a goroutine whose panics are recovered and logged with site, the
// name of what the goroutine does, and without the panic value. A nil logger
// recovers the panic and logs nothing.
//
// @spec OBS-SAFE-010
func (l *Logger) Go(site Site, f func()) { l.GoOr(site, f, nil) }

// GoOr is Go, and when f panics it also calls onPanic, so that the caller can
// record the failure f would otherwise have left unreported.
//
// @spec OBS-SAFE-010
func (l *Logger) GoOr(site Site, f func(), onPanic func()) {
	go func() {
		defer func() {
			if recover() == nil {
				return
			}
			l.Panicked(InternalErrorEvent{Site: site})
			if onPanic != nil {
				onPanic()
			}
		}()
		f()
	}()
}

// Panicked logs a panic that the caller has recovered: error.internal with the
// code PANIC and the event's site and scan. The panic value is not taken, so it
// cannot be logged.
//
// @spec OBS-SAFE-010
func (l *Logger) Panicked(e InternalErrorEvent) {
	e.ErrorCode, e.Err = ErrorPanic, nil
	l.InternalError(e)
}

// ServiceRefusedAfter logs a refusal to start that no setting caused: the
// failure, as error.internal, and then service.refused, naming no setting.
//
// @spec OBS-DATA-009
func (l *Logger) ServiceRefusedAfter(err error) {
	l.InternalError(InternalErrorEvent{ErrorCode: ErrorUnknown, Err: err})
	l.ServiceRefused(nil)
}
