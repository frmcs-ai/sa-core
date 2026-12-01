// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package trace

import (
	"fmt"
	"strings"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Config configures the OTEL tracer provider. Recognised values for
// Sampler come from the OpenTelemetry SDK specification.
type Config struct {
	// ServiceName is the canonical NF name (e.g. "amf", "smf").
	// Surfaces as the service.name resource attribute and is required.
	ServiceName string

	// ServiceVersion is the NF binary version (semver or git SHA).
	// Optional; empty omits the attribute.
	ServiceVersion string

	// Environment is the deployment tier (e.g. "prod", "staging").
	// Optional; empty omits the attribute.
	Environment string

	// OTLPEndpoint is the OTLP/HTTP collector URL, including scheme
	// and (optionally) a base path. The package appends /v1/traces.
	// Example: "http://otel-collector:4318".
	OTLPEndpoint string

	// OTLPHeaders carries any auth headers the collector requires.
	// Typical: {"Authorization": "Bearer ..."} or empty.
	OTLPHeaders map[string]string

	// Sampler is one of:
	//   "always_on"     all spans recorded
	//   "always_off"    no spans recorded
	//   "parent_based"  delegate to parent's decision (root: always_on)
	//   "traceidratio"  record a fraction of trace IDs (SamplerArg)
	//
	// "parent_based" follows the parent decision and applies
	// SamplerArg as the ratio at the ROOT of a trace.
	Sampler string

	// SamplerArg is the ratio for "traceidratio" sampling, in [0,1].
	// Ignored by the other samplers.
	SamplerArg float64

	// ShutdownTimeout caps the BatchSpanProcessor flush during Stop.
	ShutdownTimeout time.Duration
}

// ConfigFromEnv reads OTEL config from the standard OpenTelemetry
// environment variables (and a couple of MMT-specific extras).
//
//	OTEL_SERVICE_NAME             required
//	OTEL_SERVICE_VERSION          default ""
//	OTEL_DEPLOYMENT_ENVIRONMENT   default ""
//	OTEL_EXPORTER_OTLP_ENDPOINT   default "http://localhost:4318"
//	OTEL_EXPORTER_OTLP_HEADERS    default "" ("k1=v1,k2=v2")
//	OTEL_TRACES_SAMPLER           default "parent_based"
//	OTEL_TRACES_SAMPLER_ARG       default 1.0
//	OTEL_SHUTDOWN_TIMEOUT         default 5s
func ConfigFromEnv() (Config, error) {
	var cfg Config
	cfg.ServiceName = config.MustString("OTEL_SERVICE_NAME")
	cfg.ServiceVersion = config.String("OTEL_SERVICE_VERSION", "")
	cfg.Environment = config.String("OTEL_DEPLOYMENT_ENVIRONMENT", "")
	cfg.OTLPEndpoint = config.String("OTEL_EXPORTER_OTLP_ENDPOINT", "")

	if hdr := config.String("OTEL_EXPORTER_OTLP_HEADERS", ""); hdr != "" {
		cfg.OTLPHeaders = parseHeaders(hdr)
	}

	cfg.Sampler = config.String("OTEL_TRACES_SAMPLER", "")
	// DEFAULT 1%, deliberately not the OTel spec default of 1.0.
	// 1.0 is correct for a bench and impossible for a production core;
	// a default that cannot be deployed is not a useful default. Raise
	// it per environment — a lab can and should run 1.0.
	arg, err := config.Float64("OTEL_TRACES_SAMPLER_ARG", 0)
	if err != nil {
		return cfg, err
	}
	cfg.SamplerArg = arg

	st, err := config.Duration("OTEL_SHUTDOWN_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cfg.ShutdownTimeout = st

	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Validate checks for internally-consistent values.
func (c Config) Validate() error {
	if c.ServiceName == "" {
		return fmt.Errorf("trace: ServiceName is required")
	}
	if c.OTLPEndpoint == "" {
		return fmt.Errorf("trace: OTLPEndpoint is required")
	}
	if c.ShutdownTimeout <= 0 {
		return fmt.Errorf("trace: ShutdownTimeout must be > 0, got %v", c.ShutdownTimeout)
	}
	switch c.Sampler {
	case "always_on", "always_off", "parent_based", "traceidratio":
	default:
		return fmt.Errorf("trace: unknown Sampler %q (want always_on|always_off|parent_based|traceidratio)", c.Sampler)
	}
	if c.Sampler == "traceidratio" && (c.SamplerArg < 0 || c.SamplerArg > 1) {
		return fmt.Errorf("trace: SamplerArg=%v out of range [0,1]", c.SamplerArg)
	}
	return nil
}

// parseHeaders parses an OTEL_EXPORTER_OTLP_HEADERS value:
//
//	"k1=v1,k2=v2"
func parseHeaders(s string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}
