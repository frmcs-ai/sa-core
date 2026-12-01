// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package logger is a thin adapter that exposes the printf-style
// Logger surface the ported UPF control plane expects
// (logger.Get(name).Infof/Warnf/Errorf/Debugf/Info/Warn/Error) over
// this repo's slog-based oam/logger. It keeps the UPF port on the
// single oam/logger redaction path (LOG_PII_SALT etc.) without
// touching every call site.
package logger

import (
	"fmt"
	"log/slog"
)

// Logger wraps a *slog.Logger with printf-style helpers.
type Logger struct {
	sl *slog.Logger
}

// Get returns a component-tagged Logger over slog.Default(). The
// process wires slog.Default() via oam/logger.Init in main.
func Get(name string) *Logger {
	return &Logger{sl: slog.Default().With("component", name)}
}

// WithIMSI returns a Logger that tags records with the subscriber
// identity. The key "supi" is on oam/logger's sensitiveKeys list, so
// the value is tokenized/redacted on the one logging path (never
// emitted in the clear) per the project's PII rules.
func (l *Logger) WithIMSI(imsi string) *Logger {
	return &Logger{sl: l.sl.With("supi", imsi)}
}

func (l *Logger) Infof(format string, args ...any)  { l.sl.Info(fmt.Sprintf(format, args...)) }
func (l *Logger) Warnf(format string, args ...any)  { l.sl.Warn(fmt.Sprintf(format, args...)) }
func (l *Logger) Errorf(format string, args ...any) { l.sl.Error(fmt.Sprintf(format, args...)) }
func (l *Logger) Debugf(format string, args ...any) { l.sl.Debug(fmt.Sprintf(format, args...)) }

func (l *Logger) Info(msg string)  { l.sl.Info(msg) }
func (l *Logger) Warn(msg string)  { l.sl.Warn(msg) }
func (l *Logger) Error(msg string) { l.sl.Error(msg) }
func (l *Logger) Debug(msg string) { l.sl.Debug(msg) }
