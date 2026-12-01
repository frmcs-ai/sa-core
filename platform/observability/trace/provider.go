// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package trace

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// Stable OTEL resource-attribute keys. We use literal strings rather
// than a versioned semconv package import to avoid schema-URL conflicts
// with whichever semconv version the installed OTEL SDK happens to
// emit for its own auto-detected resource attributes.
const (
	attrServiceName           = "service.name"
	attrServiceVersion        = "service.version"
	attrDeploymentEnvironment = "deployment.environment"
)

// ErrNotStarted is returned by Check if the Provider hasn't been
// Started or has been Stopped.
var ErrNotStarted = errors.New("trace: provider not started")

// Provider owns the OTEL tracer provider for the process. It is the
// single point of OTEL setup: Start wires the global provider and
// propagator; Stop flushes pending spans and tears them down.
type Provider struct {
	cfg Config

	mu      sync.RWMutex
	tp      *sdktrace.TracerProvider
	started bool
}

// New constructs a Provider. Heavy lifting (resource detect, exporter
// dial) happens in Start.
func New(cfg Config) (*Provider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Provider{cfg: cfg}, nil
}

// Name implements lifecycle.Component.
func (p *Provider) Name() string { return "otel-trace" }

// Start builds the resource, OTLP exporter, sampler, and tracer
// provider, and installs them globally. Subsequent otel.Tracer()
// calls emit spans through this provider.
func (p *Provider) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started {
		return errors.New("trace: Start called twice")
	}

	res, err := buildResource(ctx, p.cfg)
	if err != nil {
		return fmt.Errorf("trace: build resource: %w", err)
	}
	exporter, err := otlptracehttp.New(ctx,
		otlptracehttp.WithEndpointURL(p.cfg.OTLPEndpoint),
		otlptracehttp.WithHeaders(p.cfg.OTLPHeaders),
	)
	if err != nil {
		return fmt.Errorf("trace: build OTLP exporter: %w", err)
	}
	sampler, err := buildSampler(p.cfg.Sampler, p.cfg.SamplerArg)
	if err != nil {
		_ = exporter.Shutdown(ctx)
		return err
	}

	p.tp = sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sampler),
	)
	otel.SetTracerProvider(p.tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))
	p.started = true
	return nil
}

// Stop flushes pending spans (up to cfg.ShutdownTimeout) and tears
// down the tracer provider. Subsequent emitted spans become no-ops
// against the noop tracer that OTEL falls back to.
func (p *Provider) Stop(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.started || p.tp == nil {
		return nil
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, p.cfg.ShutdownTimeout)
	defer cancel()
	err := p.tp.Shutdown(shutdownCtx)
	p.tp = nil
	p.started = false
	if err != nil {
		return fmt.Errorf("trace: shutdown: %w", err)
	}
	return nil
}

// Check returns nil if the provider is started. There is no
// meaningful OTLP-collector health probe from a client; the exporter
// buffers and retries on failure.
func (p *Provider) Check(_ context.Context) error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.started {
		return ErrNotStarted
	}
	return nil
}

// --- internals ---

func buildResource(ctx context.Context, cfg Config) (*resource.Resource, error) {
	attrs := []attribute.KeyValue{
		attribute.String(attrServiceName, cfg.ServiceName),
	}
	if cfg.ServiceVersion != "" {
		attrs = append(attrs, attribute.String(attrServiceVersion, cfg.ServiceVersion))
	}
	if cfg.Environment != "" {
		attrs = append(attrs, attribute.String(attrDeploymentEnvironment, cfg.Environment))
	}
	// Only the explicit attributes; SDK's own default detector still
	// runs separately and contributes host/runtime fields without
	// schema conflict.
	return resource.New(ctx, resource.WithAttributes(attrs...))
}

func buildSampler(name string, arg float64) (sdktrace.Sampler, error) {
	switch name {
	case "always_on":
		return sdktrace.AlwaysSample(), nil
	case "always_off":
		return sdktrace.NeverSample(), nil
	case "parent_based":
		// ParentBased over a RATIO root, not AlwaysSample.
		//
		// Parent-based is the right propagation rule — a child follows
		// its parent so a sampled trace is never half-recorded. The
		// question is what to do at the ROOT, and "always" is only
		// survivable at bench rates. At 500M the network runs ~3.9M
		// Service Requests per second across several NFs each, so an
		// always-sampling root is tens of millions of spans per second
		// and the exporter becomes the load: the first symptom is the
		// NFs slowing down, not the collector complaining.
		return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(arg)), nil
	case "traceidratio":
		return sdktrace.TraceIDRatioBased(arg), nil
	default:
		return nil, fmt.Errorf("trace: unknown sampler %q", name)
	}
}
