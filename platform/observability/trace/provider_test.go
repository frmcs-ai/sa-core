// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package trace_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"

	"github.com/makemytechnology/mmt-studio-core/platform/observability/trace"
)

// fakeOTLP is a minimal HTTP collector that records every POST it
// receives. Sufficient to verify that the BatchSpanProcessor flushes
// to the configured endpoint with the expected URL path.
type fakeOTLP struct {
	mu       sync.Mutex
	received [][]byte
	srv      *httptest.Server
}

func newFakeOTLP(t *testing.T) *fakeOTLP {
	t.Helper()
	f := &fakeOTLP{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.received = append(f.received, body)
		f.mu.Unlock()
		// OTLP/HTTP success body — empty 200 is sufficient for the
		// exporter to consider this batch delivered.
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeOTLP) BatchCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.received)
}

func TestProvider_SpansReachOTLPEndpoint(t *testing.T) {
	fake := newFakeOTLP(t)

	p, err := trace.New(trace.Config{
		ServiceName:     "test-nf",
		ServiceVersion:  "0.0.1",
		Environment:     "test",
		OTLPEndpoint:    fake.srv.URL,
		Sampler:         "always_on",
		ShutdownTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Emit a span via the global tracer provider that Start installed.
	_, span := otel.Tracer("test").Start(context.Background(), "test-op")
	span.End()

	// Stop forces a synchronous flush. After it returns, the fake
	// collector should have received exactly one OTLP batch.
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if got := fake.BatchCount(); got != 1 {
		t.Errorf("OTLP batch count=%d, want 1", got)
	}
}

func TestProvider_AlwaysOffEmitsNothing(t *testing.T) {
	fake := newFakeOTLP(t)
	p, _ := trace.New(trace.Config{
		ServiceName:     "test-nf",
		OTLPEndpoint:    fake.srv.URL,
		Sampler:         "always_off",
		ShutdownTimeout: time.Second,
	})
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	_, span := otel.Tracer("test").Start(context.Background(), "ignored")
	span.End()
	_ = p.Stop(context.Background())

	if got := fake.BatchCount(); got != 0 {
		t.Errorf("always_off: BatchCount=%d, want 0", got)
	}
}

func TestProvider_CheckLifecycle(t *testing.T) {
	fake := newFakeOTLP(t)
	p, _ := trace.New(trace.Config{
		ServiceName:     "test-nf",
		OTLPEndpoint:    fake.srv.URL,
		Sampler:         "always_on",
		ShutdownTimeout: time.Second,
	})
	if err := p.Check(context.Background()); !errors.Is(err, trace.ErrNotStarted) {
		t.Errorf("Check before Start=%v, want ErrNotStarted", err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := p.Check(context.Background()); err != nil {
		t.Errorf("Check after Start: %v", err)
	}
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := p.Check(context.Background()); !errors.Is(err, trace.ErrNotStarted) {
		t.Errorf("Check after Stop=%v, want ErrNotStarted", err)
	}
}

func TestProvider_StopIsIdempotent(t *testing.T) {
	fake := newFakeOTLP(t)
	p, _ := trace.New(trace.Config{
		ServiceName:     "test-nf",
		OTLPEndpoint:    fake.srv.URL,
		Sampler:         "always_on",
		ShutdownTimeout: time.Second,
	})
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("first Stop: %v", err)
	}
	if err := p.Stop(context.Background()); err != nil {
		t.Errorf("second Stop: %v", err)
	}
}

func TestProvider_StartTwiceErrors(t *testing.T) {
	fake := newFakeOTLP(t)
	p, _ := trace.New(trace.Config{
		ServiceName:     "test-nf",
		OTLPEndpoint:    fake.srv.URL,
		Sampler:         "always_on",
		ShutdownTimeout: time.Second,
	})
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()
	if err := p.Start(context.Background()); err == nil {
		t.Error("second Start should error")
	}
}

func TestConfigFromEnv_RejectsUnknownSampler(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "test")
	t.Setenv("OTEL_TRACES_SAMPLER", "weighted-coin")
	if _, err := trace.ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "Sampler") {
		t.Errorf("unknown sampler should error mentioning Sampler, got %v", err)
	}
}

func TestConfigFromEnv_Ratio(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "test")
	t.Setenv("OTEL_TRACES_SAMPLER", "traceidratio")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0.1")
	cfg, err := trace.ConfigFromEnv()
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if cfg.SamplerArg != 0.1 {
		t.Errorf("SamplerArg=%v, want 0.1", cfg.SamplerArg)
	}
}

func TestConfigFromEnv_RatioOutOfRange(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "test")
	t.Setenv("OTEL_TRACES_SAMPLER", "traceidratio")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "2.0")
	if _, err := trace.ConfigFromEnv(); err == nil {
		t.Error("ratio > 1 should be rejected")
	}
}
