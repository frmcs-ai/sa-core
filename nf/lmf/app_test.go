// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package lmf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net/http"
	"testing"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nlmf_location"
	"github.com/makemytechnology/mmt-studio-core/nf/lmf"
)

func waitReady(t *testing.T, probeAddr string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + probeAddr + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("probe never became ready")
}

func startLMF(t *testing.T) (*lmf.App, func()) {
	t.Helper()
	app, err := lmf.NewWithDeps("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("lmf.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

func determineLocation(t *testing.T, sbiAddr, supi string) gen.LocationData {
	t.Helper()
	s := supi
	in := gen.InputData{
		ExternalClientType: gen.ExternalClientType("EMERGENCY_SERVICES"),
		Supi:               &s,
		SupportedGADShapes: &[]gen.SupportedGADShapes{"POINT"},
	}
	raw, _ := json.Marshal(in)
	resp, err := http.Post("http://"+sbiAddr+"/nlmf-loc/v1/determine-location",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST determine-location: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST determine-location: status %d, want 200", resp.StatusCode)
	}
	var out gen.LocationData
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode LocationData: %v", err)
	}
	return out
}

func determineLocationStatus(t *testing.T, sbiAddr, supi string) int {
	t.Helper()
	s := supi
	in := gen.InputData{
		ExternalClientType: gen.ExternalClientType("EMERGENCY_SERVICES"),
		Supi:               &s,
		SupportedGADShapes: &[]gen.SupportedGADShapes{"POINT"},
	}
	raw, _ := json.Marshal(in)
	resp, err := http.Post("http://"+sbiAddr+"/nlmf-loc/v1/determine-location",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST determine-location: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// Without NRPPa/LPP measurements or provisioned geometry, every LMF
// replica must return the TS 29.572 §6.1.7 ProblemDetails path.
func TestLMF_DetermineLocation_NoInputsFailsClosedAcrossReplicas(t *testing.T) {
	const supi = "imsi-001010000000001"

	lmfA, stopA := startLMF(t)
	if got := determineLocationStatus(t, lmfA.SBIAddr(), supi); got != http.StatusInternalServerError {
		t.Fatalf("replica A status=%d, want 500", got)
	}

	stopA()
	lmfB, stopB := startLMF(t)
	defer stopB()

	if got := determineLocationStatus(t, lmfB.SBIAddr(), supi); got != http.StatusInternalServerError {
		t.Fatalf("replica B status=%d, want 500", got)
	}
}

// TestLMF_DetermineLocation_MultiRTT_Engine proves the positioning
// engine (TS 38.305 §8.10 Multi-RTT) runs end-to-end over SBI: a
// provisioned LMF plus a request carrying three synthetic RTT
// measurements against a known UE point returns a POINT_UNCERTAINTY_
// CIRCLE estimate within a couple of metres of ground truth.
func TestLMF_DetermineLocation_MultiRTT_Engine(t *testing.T) {
	const c = 299_792_458.0
	// Three gNBs around a truth point; perfect RTTs → trilateration.
	type site struct {
		id       string
		lat, lon float64
	}
	sites := []site{
		{"gnbA", 12.9716, 77.5946},
		{"gnbB", 12.9756, 77.5946},
		{"gnbC", 12.9736, 77.5986},
	}
	ueLat, ueLon := 12.9736, 77.5966
	haversine := func(la1, lo1, la2, lo2 float64) float64 {
		const R = 6_371_000.0
		dla := (la2 - la1) * math.Pi / 180
		dlo := (lo2 - lo1) * math.Pi / 180
		a := math.Sin(dla/2)*math.Sin(dla/2) + math.Cos(la1*math.Pi/180)*math.Cos(la2*math.Pi/180)*math.Sin(dlo/2)*math.Sin(dlo/2)
		return R * 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
	}

	var gnbJSON []map[string]any
	var rttJSON []map[string]any
	for _, s := range sites {
		gnbJSON = append(gnbJSON, map[string]any{"id": s.id, "lat": s.lat, "lon": s.lon})
		d := haversine(s.lat, s.lon, ueLat, ueLon)
		rttJSON = append(rttJSON, map[string]any{"gnbId": s.id, "rttNs": d * 2 / c * 1e9})
	}
	gnbBytes, _ := json.Marshal(gnbJSON)
	t.Setenv("LMF_GNB_SITES", string(gnbBytes))

	cfg, err := lmf.ConfigFromEnv()
	if err != nil {
		t.Fatalf("ConfigFromEnv: %v", err)
	}
	cfg.SBIAddr, cfg.ProbeAddr, cfg.MetricsAddr = "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0"
	app, err := lmf.New(cfg)
	if err != nil {
		t.Fatalf("lmf.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitReady(t, app.ProbeAddr())

	supi := "imsi-001010000000001"
	body := map[string]any{
		"externalClientType": "EMERGENCY_SERVICES",
		"supi":               supi,
		"measurements":       map[string]any{"method": "multi_rtt", "rtt": rttJSON},
	}
	raw, _ := json.Marshal(body)
	resp, err := http.Post("http://"+app.SBIAddr()+"/nlmf-loc/v1/determine-location",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
	var out gen.LocationData
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.LocationEstimate.Shape != gen.POINTUNCERTAINTYCIRCLE {
		t.Fatalf("shape = %q, want POINT_UNCERTAINTY_CIRCLE", string(out.LocationEstimate.Shape))
	}
	if out.LocationEstimate.Point == nil {
		t.Fatal("no point in estimate")
	}
	if d := haversine(out.LocationEstimate.Point.Lat, out.LocationEstimate.Point.Lon, ueLat, ueLon); d > 2.0 {
		t.Errorf("engine estimate off by %.2fm", d)
	}
	if out.LocationEstimate.Uncertainty == nil || out.LocationEstimate.Confidence == nil {
		t.Errorf("uncertainty/confidence not populated: %+v", out.LocationEstimate)
	}
}
