// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package logger is a thin compatibility shim that exposes the ported
// N3IWF code's printf-style logging API (logger.Get(name).Infof/Warnf/…)
// on top of this repo's structured slog logger (oam/logger). It keeps
// the large N3IWF port unchanged while routing everything through the
// one logging path the rest of the core uses.
package logger

import (
	"fmt"
	"log/slog"
)

// Logger wraps a *slog.Logger with the printf-style + structured methods
// the ported N3IWF packages expect.
type Logger struct {
	l *slog.Logger
}

// Get returns a component-scoped logger (mirrors the reference API).
func Get(name string) *Logger {
	return &Logger{l: slog.Default().With("component", name)}
}

// WithIMSI returns a logger tagged with the subscriber identity. The
// redaction policy of oam/logger still applies downstream.
func (g *Logger) WithIMSI(imsi string) *Logger {
	return &Logger{l: g.l.With("imsi", imsi)}
}

// printf-style helpers.
func (g *Logger) Debugf(format string, a ...any) { g.l.Debug(fmt.Sprintf(format, a...)) }
func (g *Logger) Infof(format string, a ...any)  { g.l.Info(fmt.Sprintf(format, a...)) }
func (g *Logger) Warnf(format string, a ...any)  { g.l.Warn(fmt.Sprintf(format, a...)) }
func (g *Logger) Errorf(format string, a ...any) { g.l.Error(fmt.Sprintf(format, a...)) }

// Fatalf logs at error level and returns — unlike the stdlib log.Fatal
// it does NOT exit the process (the reference's ring-buffer logger does
// not either); the ported call sites handle control flow themselves.
func (g *Logger) Fatalf(format string, a ...any) { g.l.Error(fmt.Sprintf(format, a...)) }

// structured helpers.
func (g *Logger) Debug(msg string, kv ...any) { g.l.Debug(msg, kv...) }
func (g *Logger) Info(msg string, kv ...any)  { g.l.Info(msg, kv...) }
func (g *Logger) Warn(msg string, kv ...any)  { g.l.Warn(msg, kv...) }
func (g *Logger) Error(msg string, kv ...any) { g.l.Error(msg, kv...) }
