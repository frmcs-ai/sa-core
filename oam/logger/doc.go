// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package logger is the structured logging spine for MMT Studio Core.
//
// Every NF calls MustConfigFromEnv with its stable service name and installs
// the controlled logger at bootstrap. Records carry the versioned log schema,
// service, process instance, component, optional build/environment identity,
// and an OpenTelemetry trace ID when the call uses a request/span context.
//
// Subscriber identifiers are protected before every sink and before the
// in-memory live-tail ring. Structured keys, labeled identifiers in messages
// and errors, and legacy IMSI/IMEI-shaped digit strings are converted to
// versioned 128-bit HMAC tokens. Strict production mode requires an
// operator-owned salt and forbids full PII.
//
// TraceMiddleware extracts W3C traceparent/baggage, validates X-Request-Id,
// logs route templates instead of raw URL paths, and echoes correlation
// identity. HTTPClient preserves an existing outbound transport while adding
// W3C and request-ID propagation.
//
// InitWithControl installs authenticated runtime administration on the probe
// listener through DebugHandler. LOG_ADMIN_TOKEN or LOG_ADMIN_TOKEN_FILE is
// required unless LOG_ADMIN_INSECURE is explicitly enabled for development.
// DEBUG overrides expire automatically and all mutations are audited.
//
// The in-memory ring is bounded in entry count, attribute count, and retained
// value size. It is a live diagnostic tail only. Kubernetes stdout remains
// canonical and is collected by the node-local OTLP log agent; durable
// retention belongs to the environment's configured backend.
package logger
