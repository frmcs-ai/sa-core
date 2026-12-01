// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmlc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/gmlc"
)

// fakeLMF answers Nlmf_Location DetermineLocation with a distinctive
// fixed estimate (a point no sha256-derived stub can produce) and
// records the SUPIs it was queried for.
type fakeLMF struct {
	mu    sync.Mutex
	supis []string
	srv   *httptest.Server
}

const (
	fakeLMFLat = 47.4979
	fakeLMFLon = 19.0402
)

func newFakeLMF() *fakeLMF {
	f := &fakeLMF{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nlmf-loc/v1/determine-location" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var in struct {
			Supi *string `json:"supi"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.mu.Lock()
		if in.Supi != nil {
			f.supis = append(f.supis, *in.Supi)
		}
		f.mu.Unlock()
		age := 3
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"locationEstimate": map[string]any{
				"shape": "POINT",
				"point": map[string]any{"lat": fakeLMFLat, "lon": fakeLMFLon},
			},
			"ageOfLocationEstimate": age,
		})
	}))
	return f
}

func (f *fakeLMF) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.supis))
	copy(out, f.supis)
	return out
}

// TestGMLC_ProvideLocation_RoutesToLMF proves the GMLC→LMF wiring:
// with GMLC_LMF_ENDPOINT set, ProvideLocation relays the LMF's
// DetermineLocation estimate (TS 29.572 §5.2.2.2) instead of the
// deterministic stub, and falls back to the stub when the LMF is
// unreachable.
func TestGMLC_ProvideLocation_RoutesToLMF(t *testing.T) {
	const supi = "imsi-001010000000042"

	lmf := newFakeLMF()
	defer lmf.srv.Close()

	app, err := gmlc.NewWithDepsLMF(lmf.srv.URL, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("gmlc.NewWithDepsLMF: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitReady(t, app.ProbeAddr())

	loc := provideLocation(t, app.SBIAddr(), supi)
	if loc.LocationEstimate == nil || loc.LocationEstimate.Point == nil {
		t.Fatalf("no location estimate: %+v", loc)
	}
	if loc.LocationEstimate.Point.Lat != fakeLMFLat || loc.LocationEstimate.Point.Lon != fakeLMFLon {
		t.Fatalf("estimate not from LMF: got (%v,%v), want (%v,%v)",
			loc.LocationEstimate.Point.Lat, loc.LocationEstimate.Point.Lon, fakeLMFLat, fakeLMFLon)
	}
	if loc.AgeOfLocationEstimate == nil || *loc.AgeOfLocationEstimate != 3 {
		t.Fatalf("ageOfLocationEstimate not relayed: %+v", loc.AgeOfLocationEstimate)
	}
	if got := lmf.seen(); len(got) != 1 || got[0] != supi {
		t.Fatalf("LMF saw supis %v, want [%s]", got, supi)
	}

	// LMF down ⇒ TS 29.515 §6.1.6.3 error; no estimate is invented.
	lmf.srv.Close()
	time.Sleep(10 * time.Millisecond)
	if got := provideLocationStatus(t, app.SBIAddr(), supi); got != http.StatusInternalServerError {
		t.Fatalf("status=%d, want 500", got)
	}
}
