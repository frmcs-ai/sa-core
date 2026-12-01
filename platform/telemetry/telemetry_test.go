// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package telemetry

import (
	"context"
	"testing"
	"time"
)

type recordingSink struct {
	got []LoadSample
	err error
}

func (r *recordingSink) Submit(_ context.Context, s LoadSample) error {
	if r.err != nil {
		return r.err
	}
	r.got = append(r.got, s)
	return nil
}

func TestLoadSample_Normalize(t *testing.T) {
	s := LoadSample{LoadLevel: 250, CPUUsage: 1.5, MemUsage: -0.2}.Normalize()
	if s.LoadLevel != 100 {
		t.Errorf("LoadLevel clamp = %d, want 100", s.LoadLevel)
	}
	if s.CPUUsage != 1 {
		t.Errorf("CPUUsage clamp = %v, want 1", s.CPUUsage)
	}
	if s.MemUsage != 0 {
		t.Errorf("MemUsage clamp = %v, want 0", s.MemUsage)
	}
}

func TestReporter_StampsAndSubmits(t *testing.T) {
	sink := &recordingSink{}
	r, err := NewReporter(ReporterConfig{
		NFType:       "SMF",
		NFInstanceID: "smf-1",
		Sink:         sink,
		// no Meter — the OTel gauge is optional
	})
	if err != nil {
		t.Fatalf("NewReporter: %v", err)
	}
	// Report a sample that omits identity + carries an out-of-range load.
	if err := r.Report(context.Background(), LoadSample{LoadLevel: 120, Timestamp: time.Unix(1, 0).UTC()}); err != nil {
		t.Fatalf("Report: %v", err)
	}
	if len(sink.got) != 1 {
		t.Fatalf("sink got %d samples, want 1", len(sink.got))
	}
	s := sink.got[0]
	if s.NFType != "SMF" || s.NFInstanceID != "smf-1" {
		t.Errorf("identity not stamped: %+v", s)
	}
	if s.LoadLevel != 100 {
		t.Errorf("load not normalized: %d, want 100", s.LoadLevel)
	}
}

func TestNewReporter_Validation(t *testing.T) {
	if _, err := NewReporter(ReporterConfig{Sink: &recordingSink{}}); err == nil {
		t.Error("expected error for missing NFType")
	}
	if _, err := NewReporter(ReporterConfig{NFType: "AMF"}); err == nil {
		t.Error("expected error for missing Sink")
	}
}
