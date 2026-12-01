// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ai_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/ai"
)

// memStore is an in-memory Store for unit tests (the production Store is
// UDSF-backed).
type memStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func newMemStore() *memStore { return &memStore{m: map[string][]byte{}} }

func (s *memStore) Put(_ context.Context, k string, v []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]byte, len(v))
	copy(cp, v)
	s.m[k] = cp
	return nil
}

func (s *memStore) Get(_ context.Context, k string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[k]
	if !ok {
		return nil, ai.ErrNotFound
	}
	return v, nil
}

func (s *memStore) Delete(_ context.Context, k string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
	return nil
}

func TestRegistry_CRUD(t *testing.T) {
	ctx := context.Background()
	reg := ai.NewRegistry(newMemStore())

	m := ai.Model{ID: "m1", Name: "nfload-predictor", Version: "1", Task: "NF_LOAD",
		Framework: "onnx", ArtifactURI: "s3://models/m1/1", Status: ai.StatusReady, CreatedAt: time.Unix(0, 0)}
	if err := reg.Register(ctx, m); err != nil {
		t.Fatalf("Register: %v", err)
	}
	got, err := reg.Get(ctx, "m1")
	if err != nil || got.Name != "nfload-predictor" {
		t.Fatalf("Get: %v %+v", err, got)
	}
	list, err := reg.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("List: %v len=%d", err, len(list))
	}
	if err := reg.Deregister(ctx, "m1"); err != nil {
		t.Fatalf("Deregister: %v", err)
	}
	if _, err := reg.Get(ctx, "m1"); err != ai.ErrNotFound {
		t.Fatalf("Get after deregister: want ErrNotFound, got %v", err)
	}
	list, _ = reg.List(ctx)
	if len(list) != 0 {
		t.Fatalf("List after deregister: want 0, got %d", len(list))
	}
}

func TestDeterministicEngine_Reproducible(t *testing.T) {
	ctx := context.Background()
	eng := ai.DeterministicEngine{}
	m := ai.Model{ID: "m1", Version: "1", Task: "NF_LOAD", Status: ai.StatusReady}
	in := ai.Input{Features: map[string]float64{"load": 0.8, "sessions": 1200}}

	a, err := eng.Infer(ctx, m, in)
	if err != nil {
		t.Fatalf("Infer: %v", err)
	}
	b, _ := eng.Infer(ctx, m, in)
	if a.Score != b.Score {
		t.Fatalf("engine not reproducible: %v vs %v", a.Score, b.Score)
	}
	if a.Score < 0 || a.Score > 1 {
		t.Fatalf("score out of range: %v", a.Score)
	}
	// A different input must (almost surely) change the score.
	c, _ := eng.Infer(ctx, m, ai.Input{Features: map[string]float64{"load": 0.1}})
	if c.Score == a.Score {
		t.Fatal("distinct inputs produced identical scores")
	}
	// A retired model is not servable.
	if _, err := eng.Infer(ctx, ai.Model{ID: "m1", Version: "1", Status: ai.StatusRetired}, in); err == nil {
		t.Fatal("retired model should not infer")
	}
}

func TestControlLoop_MAPEK(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	reg := ai.NewRegistry(store)
	// Two versions for the task; the loop must select the highest READY.
	_ = reg.Register(ctx, ai.Model{ID: "load-v1", Version: "1", Task: "NF_LOAD", Status: ai.StatusReady})
	_ = reg.Register(ctx, ai.Model{ID: "load-v2", Version: "2", Task: "NF_LOAD", Status: ai.StatusReady})
	_ = reg.Register(ctx, ai.Model{ID: "load-v3", Version: "3", Task: "NF_LOAD", Status: ai.StatusTraining})

	var applied []ai.Decision
	loop := &ai.ControlLoop{
		Registry: reg,
		Engine:   ai.DeterministicEngine{},
		Policy:   ai.ThresholdPolicy{Threshold: 0.5, HighAction: "SCALE_OUT", LowAction: "HOLD"},
		Actuator: actuatorFunc(func(_ context.Context, d ai.Decision) error { applied = append(applied, d); return nil }),
		Store:    store,
	}

	obs := ai.Observation{Target: "slice-1", Task: "NF_LOAD",
		Features: map[string]float64{"load": 0.9}, At: time.Unix(100, 0)}
	d, err := loop.RunOnce(ctx, obs)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if d.Version != "2" {
		t.Fatalf("loop selected version %q, want the highest READY (2)", d.Version)
	}
	if d.Action != "SCALE_OUT" && d.Action != "HOLD" {
		t.Fatalf("unexpected action %q", d.Action)
	}
	if len(applied) != 1 {
		t.Fatalf("actuator applied %d decisions, want 1", len(applied))
	}
	// Knowledge must have been externalised (survives pod death).
	if raw, err := store.Get(ctx, "knowledge/slice-1"); err != nil || len(raw) == 0 {
		t.Fatalf("knowledge not persisted: %v", err)
	}

	// No model for an unknown task → ErrNotFound-wrapped error.
	if _, err := loop.RunOnce(ctx, ai.Observation{Target: "x", Task: "UNKNOWN"}); err == nil {
		t.Fatal("expected error for task with no READY model")
	}
}

type actuatorFunc func(context.Context, ai.Decision) error

func (f actuatorFunc) Apply(ctx context.Context, d ai.Decision) error { return f(ctx, d) }
