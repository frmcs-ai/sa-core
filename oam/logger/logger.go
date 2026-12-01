// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package logger

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	oteltrace "go.opentelemetry.io/otel/trace"
)

// PIIMode controls how subscriber identifiers (SUPI/IMSI/IMEI/MSISDN/...)
// appear in log output.
type PIIMode int

const (
	// PIIRedacted hashes identifiers into operator-correlatable tokens.
	// This is the default and the only safe mode for shared log sinks.
	PIIRedacted PIIMode = iota
	// PIIFull emits identifiers verbatim. Use only for short-lived,
	// operator-controlled debug sessions.
	PIIFull
)

// Format selects the slog handler used to encode records.
type Format int

const (
	// FormatJSON uses slog.JSONHandler — the default and what NFs should
	// emit in production.
	FormatJSON Format = iota
	// FormatText uses slog.TextHandler — useful for local development.
	FormatText
)

// Config is the input to New. Defaults are filled in from environment
// variables by ConfigFromEnv.
type Config struct {
	Level  slog.Level
	Format Format
	PII    PIIMode
	// Service is the stable NF name (amf, smf, upf, ...). Every record
	// carries it as a machine-queryable attribute. Strict production
	// configuration requires it.
	Service string
	// InstanceID identifies this process/pod. It should change when a
	// replacement process starts but remain stable for that process.
	InstanceID string
	// Version and Environment align log identity with the OpenTelemetry
	// resource used by platform/observability/trace.
	Version     string
	Environment string
	// SchemaVersion identifies the structured log contract. Empty uses
	// LogSchemaVersion.
	SchemaVersion string
	// Salt is the HMAC key used to tokenize PII in PIIRedacted mode. If
	// empty, a stable build-time default is used so logs are consistent
	// within a single process; operators should set LOG_PII_SALT in
	// production so tokens cannot be precomputed from a public salt.
	Salt string
	// Out is the io.Writer records are written to. Defaults to os.Stdout
	// when zero-valued.
	Out io.Writer
	// AddSource toggles slog source location attribution. Off by default
	// because source lookup is non-trivially expensive on hot paths.
	AddSource bool
	// BufferSize is the capacity of the in-memory ring buffer used by
	// NewWithControl's debug endpoint. Zero uses a 4096-entry default.
	BufferSize int
	// AdminToken protects the runtime log-management surface. Empty
	// disables that surface unless AllowUnauthenticatedAdmin is explicitly
	// enabled for a local development process.
	AdminToken                string
	AllowUnauthenticatedAdmin bool
	// Strict enables production validation: explicit service, redaction
	// salt and admin authentication are required and full PII is rejected.
	Strict bool
}

// New constructs a *slog.Logger wired with PII redaction and trace_id
// propagation. The returned logger is safe for concurrent use.
func New(cfg Config) *slog.Logger {
	cfg = normalizeConfig(cfg)
	if err := cfg.Validate(); err != nil {
		panic(err)
	}
	if cfg.Out == nil {
		cfg.Out = os.Stdout
	}
	opts := &slog.HandlerOptions{
		Level:     cfg.Level,
		AddSource: cfg.AddSource,
	}
	var inner slog.Handler
	switch cfg.Format {
	case FormatText:
		inner = slog.NewTextHandler(cfg.Out, opts)
	default:
		inner = slog.NewJSONHandler(cfg.Out, opts)
	}
	return slog.New(newRedactionHandler(inner, cfg.PII, cfg.Salt)).With(identityArgs(cfg)...)
}

// NewWithControl builds a logger whose level is mutable at runtime and
// whose records are captured in an in-memory ring buffer, returning the
// Controller that exposes both. Use this (over New) when the process
// wants the debug endpoint: runtime level changes, per-component level
// overrides, and a "recent logs" query — see Controller.AdminHandler.
//
// The handler chain is: level gate → PII redaction → buffer tap →
// json/text writer. The writer is set to DEBUG so the level gate does
// all filtering; that lets a per-component DEBUG override surface
// records even when the global level is INFO.
func NewWithControl(cfg Config) (*slog.Logger, *Controller) {
	cfg = normalizeConfig(cfg)
	if err := cfg.Validate(); err != nil {
		panic(err)
	}
	if cfg.Out == nil {
		cfg.Out = os.Stdout
	}
	ctrl := newController(cfg.Level, cfg.BufferSize, cfg.AdminToken, cfg.AllowUnauthenticatedAdmin)
	opts := &slog.HandlerOptions{Level: slog.LevelDebug, AddSource: cfg.AddSource}
	var writer slog.Handler
	if cfg.Format == FormatText {
		writer = slog.NewTextHandler(cfg.Out, opts)
	} else {
		writer = slog.NewJSONHandler(cfg.Out, opts)
	}
	tap := newBufferTap(writer, ctrl.buf)
	redact := newRedactionHandler(tap, cfg.PII, cfg.Salt)
	gate := newLevelHandler(redact, ctrl)
	return slog.New(gate).With(identityArgs(cfg)...), ctrl
}

// Init replaces slog's default logger with one built from cfg. Call once
// at process start.
func Init(cfg Config) {
	slog.SetDefault(New(cfg))
}

// InitWithControl replaces slog's default logger with a controlled one
// (NewWithControl) and returns the Controller. Call once at process
// start when the NF wants the debug endpoint.
func InitWithControl(cfg Config) *Controller {
	l, ctrl := NewWithControl(cfg)
	slog.SetDefault(l)
	defaultController.Store(ctrl)
	return ctrl
}

// FromEnv builds a *slog.Logger from environment variables. See
// ConfigFromEnv for the recognized variables.
func FromEnv() *slog.Logger {
	return New(ConfigFromEnv())
}

// ConfigFromEnv reads logger configuration from process environment.
//
// Recognized variables:
//
//	LOG_LEVEL     debug | info | warn | error    (default: info)
//	LOG_FORMAT    json  | text                   (default: json)
//	LOG_PII       redacted | full                (default: redacted)
//	LOG_PII_SALT  any string                     (default: build-time fallback)
//	LOG_SOURCE    1/true to attach source        (default: off)
//	LOG_BUFFER    ring buffer capacity (entries) (default: 4096)
func ConfigFromEnv() Config {
	cfg, err := LoadConfigFromEnv("")
	if err != nil {
		panic(err)
	}
	return cfg
}

// String renders a PIIMode for diagnostics.
func (m PIIMode) String() string {
	switch m {
	case PIIFull:
		return "full"
	default:
		return "redacted"
	}
}

// String renders a Format for diagnostics.
func (f Format) String() string {
	switch f {
	case FormatText:
		return "text"
	default:
		return "json"
	}
}

// Validate returns a non-nil error if cfg is internally inconsistent.
// Development configuration may omit secrets; Strict production
// configuration may not.
func (c Config) Validate() error {
	if c.PII != PIIRedacted && c.PII != PIIFull {
		return fmt.Errorf("logger: invalid PIIMode %d", c.PII)
	}
	if c.Format != FormatJSON && c.Format != FormatText {
		return fmt.Errorf("logger: invalid Format %d", c.Format)
	}
	if c.BufferSize < 0 {
		return fmt.Errorf("logger: BufferSize must be >= 0, got %d", c.BufferSize)
	}
	if c.Strict {
		if strings.TrimSpace(c.Service) == "" {
			return fmt.Errorf("logger: Service is required in strict mode")
		}
		if c.PII == PIIFull {
			return fmt.Errorf("logger: full PII is forbidden in strict mode")
		}
		if strings.TrimSpace(c.Salt) == "" {
			return fmt.Errorf("logger: LOG_PII_SALT is required in strict mode")
		}
		if strings.TrimSpace(c.AdminToken) == "" || c.AllowUnauthenticatedAdmin {
			return fmt.Errorf("logger: authenticated log administration is required in strict mode")
		}
	}
	return nil
}

// Component returns a child of the process default logger tagged for a
// concrete subsystem. Per-component runtime levels only act on loggers
// created this way (or equivalently with slog.With("component", name)).
func Component(name string) *slog.Logger {
	return slog.Default().With("component", strings.TrimSpace(name))
}

// Discard returns a logger that silently drops every record. Useful for
// tests of components that take a *slog.Logger.
func Discard() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError + 1}))
}

// --- context plumbing ---

type traceCtxKey struct{}

// WithTrace returns a child context carrying traceID. Records emitted via
// slog.*Context with this context will have the trace_id attribute set
// automatically by the redaction handler.
func WithTrace(ctx context.Context, traceID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, traceCtxKey{}, traceID)
}

// TraceFromContext extracts the trace id placed by WithTrace, if any.
func TraceFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	if spanContext := oteltrace.SpanContextFromContext(ctx); spanContext.IsValid() {
		return spanContext.TraceID().String(), true
	}
	v, ok := ctx.Value(traceCtxKey{}).(string)
	return v, ok && v != ""
}
