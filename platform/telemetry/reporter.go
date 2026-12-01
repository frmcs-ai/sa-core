// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package telemetry

import (
	"context"
	"errors"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Sink receives load samples for the analytics plane. In production it
// is the DCCF's collected-data endpoint (collect once, fan out); in
// tests it is an in-memory recorder.
type Sink interface {
	Submit(ctx context.Context, s LoadSample) error
}

// Reporter is the NF-side telemetry producer. Each call to Report both
// records an OpenTelemetry gauge (for ops dashboards / the OTLP
// pipeline) and submits the sample to the Sink (for the NWDAF analytics
// plane) — the same observation, two consumers, collected once.
type Reporter struct {
	nfType       string
	nfInstanceID string
	sink         Sink
	gauge        metric.Int64Gauge // nil when no meter is configured
	attrs        []attribute.KeyValue
}

// ReporterConfig configures a Reporter.
type ReporterConfig struct {
	NFType       string       // required — the 3GPP NF type
	NFInstanceID string       // optional — this instance's UUID
	Sink         Sink         // required — where samples go (the DCCF)
	Meter        metric.Meter // optional — records the fivegc.nf.load gauge
}

// NewReporter builds a Reporter. If cfg.Meter is set, the
// fivegc.nf.load gauge is created eagerly so recording is cheap.
func NewReporter(cfg ReporterConfig) (*Reporter, error) {
	if cfg.NFType == "" {
		return nil, errors.New("telemetry: ReporterConfig.NFType is required")
	}
	if cfg.Sink == nil {
		return nil, errors.New("telemetry: ReporterConfig.Sink is required")
	}
	r := &Reporter{
		nfType:       cfg.NFType,
		nfInstanceID: cfg.NFInstanceID,
		sink:         cfg.Sink,
		attrs: []attribute.KeyValue{
			attribute.String(AttrNFType, cfg.NFType),
		},
	}
	if cfg.NFInstanceID != "" {
		r.attrs = append(r.attrs, attribute.String(AttrNFInstanceID, cfg.NFInstanceID))
	}
	if cfg.Meter != nil {
		g, err := cfg.Meter.Int64Gauge(MetricNFLoad,
			metric.WithDescription("5GC NF load level (percent, TS 23.288 §6.5)"),
			metric.WithUnit("1"))
		if err != nil {
			return nil, err
		}
		r.gauge = g
	}
	return r, nil
}

// Report records one load observation. It stamps the sample with this
// NF's identity, normalises it, records the OTel gauge (if configured),
// and submits to the Sink. The caller supplies loadLevel (0..100) and
// any optional CPU/Mem context; the timestamp is filled by the caller
// (kept explicit so this stays a pure-ish function and testable — pass
// time.Now().UTC()).
func (r *Reporter) Report(ctx context.Context, s LoadSample) error {
	s.NFType = r.nfType
	if s.NFInstanceID == "" {
		s.NFInstanceID = r.nfInstanceID
	}
	s = s.Normalize()
	if r.gauge != nil {
		r.gauge.Record(ctx, int64(s.LoadLevel), metric.WithAttributes(r.attrs...))
	}
	return r.sink.Submit(ctx, s)
}
