// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package logger

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	trace "go.opentelemetry.io/otel/trace"
)

// TraceHeader remains the public request-correlation header. W3C
// traceparent/baggage are extracted and injected alongside it.
const TraceHeader = "X-Request-Id"

var validRequestID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

type requestIDCtxKey struct{}

// WithRequestID records a validated per-request identifier for outbound SBI
// propagation. Prefer TraceMiddleware at server boundaries.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestIDCtxKey{}, requestID)
}

// RequestIDFromContext retrieves the request identifier used by TraceTransport.
func RequestIDFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	value, ok := ctx.Value(requestIDCtxKey{}).(string)
	return value, ok && value != ""
}

// TraceMiddleware extracts W3C trace context, validates or creates the
// request id, and emits a structured access record using the registered
// route pattern rather than the raw identifier-bearing URL path.
func TraceMiddleware(log *slog.Logger) func(http.Handler) http.Handler {
	if log == nil {
		log = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := otel.GetTextMapPropagator().Extract(
				r.Context(), propagation.HeaderCarrier(r.Header),
			)
			requestID := strings.TrimSpace(r.Header.Get(TraceHeader))
			if !validRequestID.MatchString(requestID) {
				requestID = newTraceID()
			}
			ctx = WithRequestID(ctx, requestID)
			traceID := requestID
			if spanContext := trace.SpanContextFromContext(ctx); spanContext.IsValid() {
				traceID = spanContext.TraceID().String()
			}
			ctx = WithTrace(ctx, traceID)

			w.Header().Set(TraceHeader, requestID)
			otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(w.Header()))

			sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
			start := time.Now()
			next.ServeHTTP(sw, r.WithContext(ctx))

			route := chi.RouteContext(ctx).RoutePattern()
			if route == "" {
				route = "unmatched"
			}
			log.LogAttrs(ctx, slog.LevelInfo, "http request",
				slog.String("event", "http.server.request"),
				slog.String("method", r.Method),
				slog.String("route", route),
				slog.Int("status", sw.status),
				slog.Int64("bytes", sw.written),
				slog.Duration("duration", time.Since(start)),
			)
		})
	}
}

// TraceTransport propagates W3C trace context and X-Request-Id on outbound
// SBI calls. It clones the request and headers, so caller-owned requests
// are never mutated.
type TraceTransport struct {
	Base http.RoundTripper
}

func (t TraceTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil {
		return nil, fmt.Errorf("logger: nil request")
	}
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	outbound := request.Clone(request.Context())
	outbound.Header = request.Header.Clone()
	if requestID, ok := RequestIDFromContext(request.Context()); ok {
		outbound.Header.Set(TraceHeader, requestID)
	}
	otel.GetTextMapPropagator().Inject(
		request.Context(), propagation.HeaderCarrier(outbound.Header),
	)
	return base.RoundTrip(outbound)
}

// HTTPClient returns a shallow copy of base with trace propagation installed.
func HTTPClient(base *http.Client) *http.Client {
	if base == nil {
		base = http.DefaultClient
	}
	client := *base
	client.Transport = TraceTransport{Base: base.Transport}
	return &client
}

// statusWriter captures response status and bytes without buffering. Unwrap
// preserves optional interfaces through http.ResponseController.
type statusWriter struct {
	http.ResponseWriter
	status      int
	written     int64
	wroteHeader bool
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(body []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(body)
	w.written += int64(n)
	return n, err
}

// newTraceID returns a cryptographically random 128-bit W3C-shaped id.
func newTraceID() string {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		panic(fmt.Errorf("logger: generate request id: %w", err))
	}
	return hex.EncodeToString(value[:])
}
