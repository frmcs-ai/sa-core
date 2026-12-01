// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/dccf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

// memState is an in-memory server.StateClient.
type memState struct {
	mu sync.Mutex
	m  map[string]state.Record
}

func newMemState() *memState                  { return &memState{m: map[string]state.Record{}} }
func (s *memState) key(a, b, c string) string { return a + "/" + b + "/" + c }
func (s *memState) PutRecord(_ context.Context, a, b, c string, r state.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[s.key(a, b, c)] = r
	return nil
}
func (s *memState) GetRecord(_ context.Context, a, b, c string) (state.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.m[s.key(a, b, c)]
	if !ok {
		return state.Record{}, state.ErrNotFound
	}
	return r, nil
}
func (s *memState) DeleteRecord(_ context.Context, a, b, c string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, s.key(a, b, c))
	return nil
}

func ingest(t *testing.T, srv *httptest.Server, s telemetry.LoadSample) {
	t.Helper()
	raw, _ := json.Marshal(s)
	resp, err := http.Post(srv.URL+"/collected-data", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ingest: status %d, want 204", resp.StatusCode)
	}
}

// TestIngest_MFAFForward: with an MFAF wired, every ingested datum is
// POSTed to the MFAF's notify resource for the configured transRefId
// (TS 23.288 §5A.3.2) as an MfafNotification whose data carries the
// sample.
func TestIngest_MFAFForward(t *testing.T) {
	type fwd struct {
		path string
		body map[string]any
	}
	got := make(chan fwd, 2)
	mfafSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		got <- fwd{path: r.URL.Path, body: body}
		w.WriteHeader(http.StatusOK)
	}))
	defer mfafSrv.Close()

	h := server.New(newMemState(), nil).WithMFAF(server.NewMFAF(mfafSrv.URL, "cfg-42"))
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	ingest(t, srv, telemetry.LoadSample{NFType: "SMF", LoadLevel: 55, Timestamp: time.Now().UTC()})

	select {
	case f := <-got:
		if f.path != "/nmfaf-3dadatamanagement/v1/configurations/cfg-42/notify" {
			t.Errorf("forward path = %s", f.path)
		}
		data, ok := f.body["data"].(map[string]any)
		if !ok {
			t.Fatalf("MfafNotification without data: %v", f.body)
		}
		if data["nfType"] != "SMF" || data["loadLevel"] != float64(55) {
			t.Errorf("forwarded datum = %v, want the ingested sample", data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("MFAF never received the forwarded datum")
	}
}

// TestIngest_NoMFAF: without an MFAF wired (the default), ingest
// behaves exactly as before — stored and 204, no forwarding attempted.
func TestIngest_NoMFAF(t *testing.T) {
	st := newMemState()
	h := server.New(st, nil)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	ingest(t, srv, telemetry.LoadSample{NFType: "AMF", LoadLevel: 30})

	// The datum is fetchable — the legacy collect-once path is intact.
	resp, err := http.Get(srv.URL + "/collected-data/AMF")
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("fetch after ingest: status %d, want 200", resp.StatusCode)
	}
}

// TestIngest_MFAFDown: the MFAF being unreachable must not affect
// ingest (async, best-effort) — the datum is still stored and 204
// returned.
func TestIngest_MFAFDown(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	dead.Close() // unreachable endpoint

	h := server.New(newMemState(), nil).WithMFAF(server.NewMFAF(dead.URL, "cfg-1"))
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	ingest(t, srv, telemetry.LoadSample{NFType: "UPF", LoadLevel: 80})

	resp, err := http.Get(srv.URL + "/collected-data/UPF")
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("fetch after ingest with MFAF down: status %d, want 200", resp.StatusCode)
	}
}
