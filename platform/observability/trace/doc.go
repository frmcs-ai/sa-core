// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package trace sets up OpenTelemetry distributed tracing for an NF.
//
// On Start, this package:
//
//   - builds an OTLP/HTTP exporter pointed at OTEL_EXPORTER_OTLP_ENDPOINT,
//   - builds a Resource describing the process (service.name,
//     service.version, deployment.environment) per OpenTelemetry
//     semantic conventions,
//   - registers a BatchSpanProcessor + TracerProvider as the global
//     OTEL provider, and
//   - installs a CompositeTextMapPropagator (W3C TraceContext +
//     Baggage) so spans cross NF boundaries via SBI HTTP headers.
//
// After Start returns, NF code uses the standard otel.Tracer("...")
// API; spans propagate to the configured backend asynchronously.
// On Stop, the BatchSpanProcessor flushes pending spans within the
// ShutdownTimeout before the process exits.
//
// Use case from the implementation plan: one UE attach request fans
// out into AMF -> AUSF -> UDM -> UDR -> UDSF calls; a single OTEL
// trace links them all. Phase 5 of the plan formalises this — this
// package is the substrate primitive it builds on.
package trace
