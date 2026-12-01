// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/nwdaf/internal/server"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

// fakeADRF records the analytics the NWDAF stores.
type fakeADRF struct {
	mu      sync.Mutex
	records []struct{ dataSetId, payload string }
}

func (f *fakeADRF) Store(_ context.Context, dataSetId, _ string, payload string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records = append(f.records, struct{ dataSetId, payload string }{dataSetId, payload})
	return nil
}

// TestGetAnalytics_PersistsToADRF proves the NWDAF→ADRF wiring
// (TS 23.288 §6.2.3.2): a served analytics is also stored in the ADRF
// under the analytics id, with the same payload the consumer received.
func TestGetAnalytics_PersistsToADRF(t *testing.T) {
	coll := &fakeCollector{samples: map[string][]telemetry.LoadSample{
		"SMF": {{LoadLevel: 40}, {LoadLevel: 60}, {LoadLevel: 80}},
	}}
	adrf := &fakeADRF{}
	h := server.New(newMemState(), nil).WithCollector(coll).WithADRF(adrf)
	srv := httptest.NewServer(server.Router(h))
	defer srv.Close()

	out := getAnalytics(t, srv, "event-id=NF_LOAD&nf-type=SMF")

	adrf.mu.Lock()
	defer adrf.mu.Unlock()
	if len(adrf.records) != 1 {
		t.Fatalf("ADRF stored %d records, want 1", len(adrf.records))
	}
	if adrf.records[0].dataSetId != "NF_LOAD" {
		t.Fatalf("ADRF dataSetId = %q, want NF_LOAD", adrf.records[0].dataSetId)
	}
	// The stored payload must round-trip to the same analytics.
	var stored map[string]any
	if err := json.Unmarshal([]byte(adrf.records[0].payload), &stored); err != nil {
		t.Fatalf("stored payload not JSON: %v", err)
	}
	if stored["loadLevel"] != out["loadLevel"] {
		t.Fatalf("ADRF loadLevel = %v, want %v (served)", stored["loadLevel"], out["loadLevel"])
	}
}
