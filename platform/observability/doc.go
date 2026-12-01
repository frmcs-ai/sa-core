// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package observability groups the substrate observability primitives.
//
// Subpackages:
//
//	health   - Kubernetes-shaped /healthz (liveness) and /readyz
//	           (readiness) HTTP handlers. /readyz aggregates a registry
//	           of named CheckFuncs; each platform backend (db, state,
//	           leader, ...) registers itself here so a single endpoint
//	           reflects the NF's overall serve-readiness.
//
//	metrics  - Prometheus registry with the Go runtime + process
//	           collectors pre-registered. NFs add their own counters,
//	           histograms, gauges to the same registry and expose them
//	           via the package's HTTP handler.
//
// Logging (oam/logger) lives in oam/ rather than under here because
// the project treats it as part of the 3GPP O&M plane (alongside
// performance management and fault management). Tracing (OTEL) will
// land in observability/trace in a later phase.
package observability
