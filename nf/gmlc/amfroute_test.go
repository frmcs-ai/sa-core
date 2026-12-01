// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmlc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/gmlc"
)

// fakeAMF answers Namf_Location ProvidePositioningInfo (TS 29.518
// §5.5.2.2) with a distinctive fixed estimate, records the request
// paths + bodies, and 404s any ueContextId not in `known`.
type fakeAMF struct {
	mu     sync.Mutex
	paths  []string
	bodies []string
	known  map[string]bool
	srv    *httptest.Server
}

const (
	fakeAMFLat = 52.5200
	fakeAMFLon = 13.4050
)

func newFakeAMF(knownSupis ...string) *fakeAMF {
	f := &fakeAMF{known: map[string]bool{}}
	for _, s := range knownSupis {
		f.known[s] = true
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.paths = append(f.paths, r.Method+" "+r.URL.Path)
		f.bodies = append(f.bodies, string(body))
		f.mu.Unlock()

		// Extract {ueContextId} from /namf-loc/v1/{ueContextId}/provide-pos-info.
		var ueCtxID string
		const pfx, sfx = "/namf-loc/v1/", "/provide-pos-info"
		if p := r.URL.Path; len(p) > len(pfx)+len(sfx) &&
			p[:len(pfx)] == pfx && p[len(p)-len(sfx):] == sfx {
			ueCtxID = p[len(pfx) : len(p)-len(sfx)]
		}
		if ueCtxID == "" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if !f.known[ueCtxID] {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"status":404,"cause":"CONTEXT_NOT_FOUND"}`))
			return
		}
		age := 2
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"locationEstimate": map[string]any{
				"shape": "POINT",
				"point": map[string]any{"lat": fakeAMFLat, "lon": fakeAMFLon},
			},
			"ageOfLocationEstimate": age,
		})
	}))
	return f
}

func (f *fakeAMF) seen() (paths, bodies []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...), append([]string(nil), f.bodies...)
}

// TestGMLC_ProvideLocation_RoutesViaAMF proves the spec-shaped hop:
// with GMLC_AMF_ENDPOINT set, ProvideLocation calls the AMF's
// provide-pos-info custom operation (TS 29.518 §6.4.3.2.4.2) for the
// target SUPI and relays the AMF's estimate.
func TestGMLC_ProvideLocation_RoutesViaAMF(t *testing.T) {
	const supi = "imsi-001010000000042"

	amf := newFakeAMF(supi)
	defer amf.srv.Close()

	app, err := gmlc.NewWithDepsAMF(amf.srv.URL, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("gmlc.NewWithDepsAMF: %v", err)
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
	if loc.LocationEstimate.Point.Lat != fakeAMFLat || loc.LocationEstimate.Point.Lon != fakeAMFLon {
		t.Fatalf("estimate not from AMF: got (%v,%v), want (%v,%v)",
			loc.LocationEstimate.Point.Lat, loc.LocationEstimate.Point.Lon, fakeAMFLat, fakeAMFLon)
	}
	if loc.AgeOfLocationEstimate == nil || *loc.AgeOfLocationEstimate != 2 {
		t.Fatalf("ageOfLocationEstimate not relayed: %+v", loc.AgeOfLocationEstimate)
	}
	if loc.Supi == nil || *loc.Supi != supi {
		t.Fatalf("supi not echoed: %+v", loc.Supi)
	}

	paths, bodies := amf.seen()
	if len(paths) != 1 || paths[0] != "POST /namf-loc/v1/"+supi+"/provide-pos-info" {
		t.Fatalf("AMF saw %v, want the provide-pos-info custom operation", paths)
	}
	// The RequestPosInfo carries the TS 29.518 §6.4.6.2.2 mandatory
	// IEs plus the mapped GAD shape.
	var req struct {
		LcsClientType         string  `json:"lcsClientType"`
		LcsLocation           string  `json:"lcsLocation"`
		Supi                  *string `json:"supi"`
		LcsSupportedGADShapes *string `json:"lcsSupportedGADShapes"`
	}
	if err := json.Unmarshal([]byte(bodies[0]), &req); err != nil {
		t.Fatalf("decode RequestPosInfo: %v", err)
	}
	if req.LcsClientType != "EMERGENCY_SERVICES" || req.LcsLocation != "CURRENT_LOCATION" {
		t.Fatalf("mandatory IEs wrong: %s", bodies[0])
	}
	if req.Supi == nil || *req.Supi != supi {
		t.Fatalf("supi not forwarded: %s", bodies[0])
	}
	if req.LcsSupportedGADShapes == nil || *req.LcsSupportedGADShapes != "POINT" {
		t.Fatalf("GAD shape not mapped: %s", bodies[0])
	}
}

// TestGMLC_ProvideLocation_AMFUnknownUE proves the error mapping: a
// 404 CONTEXT_NOT_FOUND from the AMF surfaces as the GMLC's own
// not-found ProblemDetails (TS 29.515 §6.1.6.3) — no stub fallback,
// because the serving AMF is authoritative for "no such UE".
func TestGMLC_ProvideLocation_AMFUnknownUE(t *testing.T) {
	amf := newFakeAMF() // knows no UEs
	defer amf.srv.Close()

	app, err := gmlc.NewWithDepsAMF(amf.srv.URL, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("gmlc.NewWithDepsAMF: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitReady(t, app.ProbeAddr())

	body := []byte(`{"externalClientType":"EMERGENCY_SERVICES","supi":"imsi-001019999999999"}`)
	resp, err := http.Post("http://"+app.SBIAddr()+"/ngmlc-loc/v1/provide-location",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST provide-location: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d, want 404", resp.StatusCode)
	}
	var pd struct {
		Cause *string `json:"cause"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pd)
	if pd.Cause == nil || *pd.Cause != "CONTEXT_NOT_FOUND" {
		t.Fatalf("cause = %v, want CONTEXT_NOT_FOUND", pd.Cause)
	}
}

// A failed Namf_Location operation returns the TS 29.515 error path;
// it must not generate an estimate or switch to an unselected route.
func TestGMLC_ProvideLocation_AMFDownFailsClosed(t *testing.T) {
	const supi = "imsi-001010000000042"

	amf := newFakeAMF(supi)
	app, err := gmlc.NewWithDepsAMF(amf.srv.URL, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("gmlc.NewWithDepsAMF: %v", err)
	}
	amf.srv.Close() // AMF dead before the query
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitReady(t, app.ProbeAddr())

	if got := provideLocationStatus(t, app.SBIAddr(), supi); got != http.StatusInternalServerError {
		t.Fatalf("status=%d, want 500", got)
	}
}

// TestGMLC_DirectLMFPath_ByteIdentical pins the exact Nlmf InputData
// the GMLC sends on the direct GMLC→LMF path (GMLC_AMF_ENDPOINT
// unset): the AMF-hop feature must leave that wire request
// byte-identical.
func TestGMLC_DirectLMFPath_ByteIdentical(t *testing.T) {
	const supi = "imsi-001010000000042"

	var (
		mu   sync.Mutex
		body string
	)
	lmf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		body = string(raw)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"locationEstimate":{"shape":"POINT","point":{"lat":1,"lon":2}}}`))
	}))
	defer lmf.Close()

	app, err := gmlc.NewWithDepsLMF(lmf.URL, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("gmlc.NewWithDepsLMF: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitReady(t, app.ProbeAddr())

	_ = provideLocation(t, app.SBIAddr(), supi)

	mu.Lock()
	got := body
	mu.Unlock()
	// Pinned wire bytes of the pre-AMF direct path (nlmf InputData,
	// struct field order of the generated codec).
	want := `{"externalClientType":"EMERGENCY_SERVICES","supi":"` + supi + `","supportedGADShapes":["POINT"]}`
	if got != want {
		t.Fatalf("direct-LMF request drifted:\n got: %s\nwant: %s", got, want)
	}
}
