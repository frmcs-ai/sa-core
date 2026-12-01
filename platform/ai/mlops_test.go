// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ai

import (
	"context"
	"testing"
)

// mapStore is a minimal in-memory Store for the internal MLOps tests
// (the shared newMemStore lives in the external ai_test package).
type mapStore struct{ m map[string][]byte }

func newMapStore() *mapStore { return &mapStore{m: map[string][]byte{}} }
func (s *mapStore) Put(_ context.Context, k string, v []byte) error {
	s.m[k] = append([]byte(nil), v...)
	return nil
}
func (s *mapStore) Get(_ context.Context, k string) ([]byte, error) {
	v, ok := s.m[k]
	if !ok {
		return nil, ErrNotFound
	}
	return v, nil
}
func (s *mapStore) Delete(_ context.Context, k string) error { delete(s.m, k); return nil }

func TestDetectDrift(t *testing.T) {
	base := map[string]float64{"accuracy": 0.90, "latencyMs": 10}
	// accuracy fell 10% (0.90→0.81 = 10% rel), latency steady.
	rep := DetectDrift(base, map[string]float64{"accuracy": 0.81, "latencyMs": 10}, 0.08)
	if !rep.Drifted || rep.Metric != "accuracy" {
		t.Fatalf("expected drift on accuracy, got %+v", rep)
	}
	// Same snapshot, higher threshold → no drift.
	if rep := DetectDrift(base, map[string]float64{"accuracy": 0.81, "latencyMs": 10}, 0.2); rep.Drifted {
		t.Errorf("expected no drift at threshold 0.2, got %+v", rep)
	}
	// No shared metrics → no drift.
	if rep := DetectDrift(base, map[string]float64{"other": 1}, 0.01); rep.Drifted {
		t.Errorf("expected no drift with no shared metrics, got %+v", rep)
	}
}

func mlopsFixture(t *testing.T) (*MLOps, context.Context) {
	t.Helper()
	reg := NewRegistry(newMapStore())
	ctx := context.Background()
	// A served model with a training baseline.
	if err := reg.Register(ctx, Model{
		ID: "nfload@1", Name: "nfload", Version: "1", Task: "NF_LOAD",
		Status: StatusReady, Metrics: map[string]float64{"accuracy": 0.9},
		Baseline: map[string]float64{"accuracy": 0.9},
	}); err != nil {
		t.Fatal(err)
	}
	o := &MLOps{Registry: reg, Trainer: RegisterTrainer{Registry: reg}}
	return o, ctx
}

func TestMLOps_Evaluate_TriggersRetrainOnDrift(t *testing.T) {
	o, ctx := mlopsFixture(t)
	// Live accuracy collapsed → drift → retrain.
	rep, ref, err := o.Evaluate(ctx, "NF_LOAD", map[string]float64{"accuracy": 0.6}, 0.1)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !rep.Drifted {
		t.Fatalf("expected drift, got %+v", rep)
	}
	if ref == nil {
		t.Fatal("expected a retrain to be triggered")
	}
	// The new version is registered TRAINING with lineage back to v1.
	m, err := o.Registry.Get(ctx, ref.ID)
	if err != nil {
		t.Fatalf("get retrained: %v", err)
	}
	if m.Status != StatusTraining {
		t.Errorf("retrained status = %q, want TRAINING", m.Status)
	}
	if m.Lineage == nil || m.Lineage.ParentVersion != "1" {
		t.Errorf("lineage not set to parent v1: %+v", m.Lineage)
	}
	if m.Version != "2" {
		t.Errorf("version = %q, want 2", m.Version)
	}
}

func TestMLOps_Evaluate_NoDriftNoRetrain(t *testing.T) {
	o, ctx := mlopsFixture(t)
	rep, ref, err := o.Evaluate(ctx, "NF_LOAD", map[string]float64{"accuracy": 0.89}, 0.1)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if rep.Drifted || ref != nil {
		t.Errorf("expected no drift / no retrain, got drift=%v ref=%v", rep.Drifted, ref)
	}
}

func TestMLOps_Promote_RetiresPrevious(t *testing.T) {
	o, ctx := mlopsFixture(t)
	// Retrain (registers v2 TRAINING), then promote it.
	_, ref, err := o.Evaluate(ctx, "NF_LOAD", map[string]float64{"accuracy": 0.5}, 0.1)
	if err != nil || ref == nil {
		t.Fatalf("expected retrain: err=%v ref=%v", err, ref)
	}
	if _, err := o.Promote(ctx, ref.ID); err != nil {
		t.Fatalf("Promote: %v", err)
	}
	// v1 must now be RETIRED, v2 READY — exactly one READY for the task.
	v1, _ := o.Registry.Get(ctx, "nfload@1")
	v2, _ := o.Registry.Get(ctx, ref.ID)
	if v1.Status != StatusRetired {
		t.Errorf("v1 status = %q, want RETIRED", v1.Status)
	}
	if v2.Status != StatusReady {
		t.Errorf("v2 status = %q, want READY", v2.Status)
	}
	served, err := readyModel(ctx, o.Registry, "NF_LOAD")
	if err != nil || served.ID != ref.ID {
		t.Errorf("served model = %v (err %v), want %s", served.ID, err, ref.ID)
	}
}

func TestIncrementVersion(t *testing.T) {
	cases := map[string]string{"1.0.0": "1.0.1", "7": "8", "": "1", "v3": "v3.1"}
	for in, want := range cases {
		if got := incrementVersion(in); got != want {
			t.Errorf("incrementVersion(%q) = %q, want %q", in, got, want)
		}
	}
}
