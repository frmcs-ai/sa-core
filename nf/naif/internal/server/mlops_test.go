// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/naif/internal/server"
	"github.com/makemytechnology/mmt-studio-core/platform/ai"
)

// mapStore is an in-memory ai.Store for the NAIF server tests.
type mapStore struct{ m map[string][]byte }

func newMapStore() *mapStore { return &mapStore{m: map[string][]byte{}} }
func (s *mapStore) Put(_ context.Context, k string, v []byte) error {
	s.m[k] = append([]byte(nil), v...)
	return nil
}
func (s *mapStore) Get(_ context.Context, k string) ([]byte, error) {
	v, ok := s.m[k]
	if !ok {
		return nil, ai.ErrNotFound
	}
	return v, nil
}
func (s *mapStore) Delete(_ context.Context, k string) error { delete(s.m, k); return nil }

func newNAIF(t *testing.T) (*httptest.Server, *ai.Registry) {
	t.Helper()
	reg := ai.NewRegistry(newMapStore())
	h := server.New(reg, ai.DeterministicEngine{}, nil)
	srv := httptest.NewServer(server.Router(h))
	t.Cleanup(srv.Close)
	return srv, reg
}

// TestNAIF_DriftCheck_RetrainThenPromote drives the MLOps closed loop
// over the NAIF API: register a served model with a baseline, report a
// drifted metric (→ retrain), then promote the new version (→ old
// retired). This is the model-freshness loop the roadmap called for.
func TestNAIF_DriftCheck_RetrainThenPromote(t *testing.T) {
	srv, reg := newNAIF(t)
	ctx := context.Background()

	// A served NF_LOAD model, baseline accuracy 0.9.
	if err := reg.Register(ctx, ai.Model{
		ID: "nfload@1", Name: "nfload", Version: "1", Task: "NF_LOAD",
		Status: ai.StatusReady, Baseline: map[string]float64{"accuracy": 0.9},
	}); err != nil {
		t.Fatal(err)
	}

	// Drift check: live accuracy collapsed to 0.6 → retrain.
	body, _ := json.Marshal(server.DriftCheckRequest{
		Task: "NF_LOAD", Observed: map[string]float64{"accuracy": 0.6}, Threshold: 0.1,
	})
	resp, err := http.Post(srv.URL+"/drift-check", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("drift-check: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("drift-check status=%d, want 200", resp.StatusCode)
	}
	var dc server.DriftCheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&dc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !dc.Report.Drifted {
		t.Fatalf("expected drift, got %+v", dc.Report)
	}
	if dc.Retrained == nil {
		t.Fatal("expected a retrain to be triggered")
	}

	// The retrained version is TRAINING; promote it.
	promoted := dc.Retrained.ID
	presp, err := http.Post(srv.URL+"/models/"+promoted+"/promote", "application/json", nil)
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	defer presp.Body.Close()
	if presp.StatusCode != http.StatusOK {
		t.Fatalf("promote status=%d, want 200", presp.StatusCode)
	}

	// v1 retired, v2 ready.
	v1, _ := reg.Get(ctx, "nfload@1")
	v2, _ := reg.Get(ctx, promoted)
	if v1.Status != ai.StatusRetired {
		t.Errorf("v1 status = %q, want RETIRED", v1.Status)
	}
	if v2.Status != ai.StatusReady {
		t.Errorf("v2 status = %q, want READY", v2.Status)
	}
}

func TestNAIF_DriftCheck_NoModel404(t *testing.T) {
	srv, _ := newNAIF(t)
	body, _ := json.Marshal(server.DriftCheckRequest{
		Task: "UNKNOWN", Observed: map[string]float64{"accuracy": 0.6}, Threshold: 0.1,
	})
	resp, err := http.Post(srv.URL+"/drift-check", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("drift-check: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d, want 404 (no served model)", resp.StatusCode)
	}
}
