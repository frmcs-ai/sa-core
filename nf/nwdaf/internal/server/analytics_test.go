// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/nwdaf/internal/server"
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

// fakeCollector is a server.DataCollector returning canned samples.
type fakeCollector struct {
	samples map[string][]telemetry.LoadSample
	err     error
}

func (f *fakeCollector) CollectedData(_ context.Context, nfType string) ([]telemetry.LoadSample, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.samples[nfType], nil
}

func getAnalytics(t *testing.T, srv *httptest.Server, query string) map[string]any {
	t.Helper()
	resp, err := http.Get(srv.URL + "/nnwdaf-analyticsinfo/v1/analytics?" + query)
	if err != nil {
		t.Fatalf("GET analytics: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

func getAnalyticsStatus(t *testing.T, srv *httptest.Server, query string) int {
	t.Helper()
	resp, err := http.Get(srv.URL + "/nnwdaf-analyticsinfo/v1/analytics?" + query)
	if err != nil {
		t.Fatalf("GET analytics: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// TestGetAnalytics_NFLoad_FromDCCF proves NF load analytics (TS 23.288
// §6.5) are computed as the mean of the DCCF-collected samples, not the
// fabricated fallback: SMF samples {40,60,80} → loadLevel 60.
func TestGetAnalytics_NFLoad_FromDCCF(t *testing.T) {
	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"SMF": {{LoadLevel: 40}, {LoadLevel: 60}, {LoadLevel: 80}},
	}}
	h := server.New(newMemState(), nil).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	out := getAnalytics(t, srv, "event-id=NF_LOAD&nf-type=SMF")
	if got := out["loadLevel"]; got != float64(60) {
		t.Errorf("loadLevel = %v, want 60 (mean of 40,60,80)", got)
	}
	// TS 29.520 confidence is conditional for a prediction. This result
	// is an observed-window average, so no invented confidence is sent.
	if got := out["confidence"]; got != nil {
		t.Errorf("confidence = %v, want absent", got)
	}
}

// NF_EE is not a TS 29.520 NwdafEvent; energy is requested as an
// analytics subset of NF_LOAD when EneNA is supported. Reject the
// former private event name rather than emitting a non-codec message.
func TestGetAnalytics_RejectsPrivateEnergyEvent(t *testing.T) {
	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"SMF": {
			{DataVolumeKbit: 1500, EnergyJoule: 3},
			{DataVolumeKbit: 500, EnergyJoule: 1},
		},
	}}
	h := server.New(newMemState(), nil).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	if got := getAnalyticsStatus(t, srv, "event-id=NF_EE&nf-type=SMF"); got != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400", got)
	}
}

// TestGetAnalytics_Slice covers the per-slice analytics (subject =
// slice_<snssai>): SLICE_LOAD_LEVEL (TS 23.288 §6.3).
func TestGetAnalytics_Slice(t *testing.T) {
	const snssai = "1-000001"
	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		telemetry.SliceSubject(snssai): {
			{SNSSAI: snssai, LoadLevel: 30, DataVolumeKbit: 900, EnergyJoule: 3},
			{SNSSAI: snssai, LoadLevel: 50, DataVolumeKbit: 100, EnergyJoule: 1},
		},
	}}
	h := server.New(newMemState(), nil).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	// SLICE_LOAD_LEVEL: mean(30,50)=40.
	load := getAnalytics(t, srv, "event-id=SLICE_LOAD_LEVEL&snssai="+snssai)
	if load["loadLevel"] != float64(40) {
		t.Errorf("slice load = %v, want 40", load["loadLevel"])
	}
}

func TestGetAnalytics_RejectsPrivateEnergyEventWithoutEnergyData(t *testing.T) {
	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"SMF": {{LoadLevel: 50}}, // no EnergyJoule
	}}
	h := server.New(newMemState(), nil).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	if got := getAnalyticsStatus(t, srv, "event-id=NF_EE&nf-type=SMF"); got != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400", got)
	}
}

// No collected data maps to the TS 29.520 §6.1 404 response; no load
// level is synthesized from the subject string.
func TestGetAnalytics_NFLoad_NoDataFailsClosed(t *testing.T) {
	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{}} // empty
	h := server.New(newMemState(), nil).WithCollector(coll)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	if got := getAnalyticsStatus(t, srv, "event-id=NF_LOAD&nf-type=SMF"); got != http.StatusNotFound {
		t.Fatalf("status=%d, want 404", got)
	}
}
