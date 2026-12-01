// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package amf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/nf/amf"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/gmlc"
	"github.com/makemytechnology/mmt-studio-core/nf/lmf"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// startLMFWithSite brings up a real LMF whose engine is provisioned
// with one surveyed gNB site, via the same LMF_GNB_SITES env path
// production uses.
func startLMFWithSite(t *testing.T, gnbID string, lat, lon float64) (sbiURL string, stop func()) {
	t.Helper()
	t.Setenv("LMF_SBI_ADDR", "127.0.0.1:0")
	t.Setenv("LMF_PROBE_ADDR", "127.0.0.1:0")
	t.Setenv("LMF_METRICS_ADDR", "127.0.0.1:0")
	t.Setenv("LMF_GNB_SITES",
		`[{"id":"`+gnbID+`","lat":`+jsonNum(lat)+`,"lon":`+jsonNum(lon)+`}]`)
	cfg, err := lmf.ConfigFromEnv()
	if err != nil {
		t.Fatalf("lmf.ConfigFromEnv: %v", err)
	}
	app, err := lmf.New(cfg)
	if err != nil {
		t.Fatalf("lmf.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitHTTPReady(t, app.ProbeAddr())
	return "http://" + app.SBIAddr(), func() { cancel(); <-done }
}

func jsonNum(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

// startAMFWithLMF is startAMF plus AMF_LMF_ENDPOINT — the Namf_Location
// surface is mounted and relays to the given LMF.
func startAMFWithLMF(t *testing.T, udsfURL, lmfURL, amfName string) (*amf.App, func()) {
	t.Helper()
	cfg := amf.Config{
		UDSF: state.Config{
			Endpoint:        udsfURL,
			APIVersion:      "v1",
			RequestTimeout:  5 * time.Second,
			DialTimeout:     2 * time.Second,
			IdleConnTimeout: 10 * time.Second,
		},
		NfInstanceId:  uuid.New(),
		NGAPAddr:      "127.0.0.1:0",
		NGAPTransport: "tcp", // Explicit in-process test transport.
		SBIAddr:       "127.0.0.1:0",
		ProbeAddr:     "127.0.0.1:0",
		MetricsAddr:   "127.0.0.1:0",
		Identity:      defaultIdentity(amfName),
		LMFEndpoint:   lmfURL,
	}
	a, err := amf.New(cfg)
	if err != nil {
		t.Fatalf("amf.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	waitHTTPReady(t, a.ProbeAddr())
	return a, func() { cancel(); <-done }
}

func waitHTTPReady(t *testing.T, probeAddr string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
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

// TestAMF_LocationChain_GMLCToAMFToLMF composes the spec-shaped
// location chain in-process — real GMLC → real AMF (Namf_Location
// ProvidePositioningInfo, TS 29.518 §5.5.2.2) → real LMF
// (Nlmf_Location DetermineLocation, TS 29.572 §5.2.2.2) — and proves
// the AMF's UE-context enrichment reaches the LMF's engine: the UECtx
// serving-gNB identity anchors the E-CID estimate at the provisioned
// gNB site, a point neither NF's per-UE stub can produce. An unknown
// SUPI surfaces as the GMLC's 404.
func TestAMF_LocationChain_GMLCToAMFToLMF(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	const (
		supi    = "imsi-001010000000042"
		gnbID   = "02f839:0012d687"
		siteLat = 48.2082
		siteLon = 16.3738
	)

	valkeyEP, downVK := startValkey(t, ctx)
	defer downVK()
	udsfURL, stopUDSF := startUDSF(t, valkeyEP)
	defer stopUDSF()

	lmfURL, stopLMF := startLMFWithSite(t, gnbID, siteLat, siteLon)
	defer stopLMF()

	amfApp, stopAMF := startAMFWithLMF(t, udsfURL, lmfURL, "amf-loc-1")
	defer stopAMF()

	// Seed the UE the AMF "serves": the SUPI index + UECtx a completed
	// registration would have persisted (the NAS legs are exercised by
	// the 5G-AKA suites; this test targets the SBI location chain).
	sc, err := state.New(state.Config{
		Endpoint:        udsfURL,
		APIVersion:      "v1",
		RequestTimeout:  3 * time.Second,
		DialTimeout:     2 * time.Second,
		IdleConnTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := sc.Start(ctx); err != nil {
		t.Fatalf("state.Start: %v", err)
	}
	defer sc.Stop(ctx)
	const amfUeNgapID = int64(7)
	if err := gmm.WriteSUPIIndex(ctx, sc, supi, gmm.UEIndex{AMFUENGAPID: amfUeNgapID, RANUENGAPID: 3}); err != nil {
		t.Fatalf("seed SUPI index: %v", err)
	}
	ueCtx, err := json.Marshal(gmm.UECtx{
		State:          gmm.UEStateRegistered,
		AMFUENGAPID:    amfUeNgapID,
		RANUENGAPID:    3,
		GNBGlobalIDHex: gnbID,
		SUPI:           supi,
	})
	if err != nil {
		t.Fatalf("marshal UECtx: %v", err)
	}
	if err := sc.PutRecord(ctx, "amf", "ue-ctx", gmm.RecordIDFor(amfUeNgapID), state.Record{
		Body: ueCtx, ContentType: "application/json",
	}); err != nil {
		t.Fatalf("seed UECtx: %v", err)
	}

	// GMLC routes via the AMF (GMLC_AMF_ENDPOINT equivalent).
	gmlcApp, err := gmlc.NewWithDepsAMF("http://"+amfApp.SBIAddr(),
		"127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("gmlc.NewWithDepsAMF: %v", err)
	}
	gctx, gcancel := context.WithCancel(context.Background())
	gdone := make(chan error, 1)
	go func() { gdone <- gmlcApp.Run(gctx) }()
	defer func() { gcancel(); <-gdone }()
	waitHTTPReady(t, gmlcApp.ProbeAddr())

	// Known UE: the chain answers with the gNB-site E-CID anchor.
	body := []byte(`{"externalClientType":"EMERGENCY_SERVICES","supi":"` + supi + `"}`)
	resp, err := http.Post("http://"+gmlcApp.SBIAddr()+"/ngmlc-loc/v1/provide-location",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST provide-location: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("provide-location: status %d, want 200", resp.StatusCode)
	}
	var loc struct {
		Supi             *string `json:"supi"`
		LocationEstimate *struct {
			Point *struct {
				Lat float64 `json:"lat"`
				Lon float64 `json:"lon"`
			} `json:"point"`
		} `json:"locationEstimate"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&loc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if loc.LocationEstimate == nil || loc.LocationEstimate.Point == nil {
		t.Fatal("no location estimate")
	}
	if loc.LocationEstimate.Point.Lat != siteLat || loc.LocationEstimate.Point.Lon != siteLon {
		t.Fatalf("estimate (%v,%v) is not the serving-gNB E-CID anchor (%v,%v) — the UECtx enrichment did not reach the LMF engine",
			loc.LocationEstimate.Point.Lat, loc.LocationEstimate.Point.Lon, siteLat, siteLon)
	}
	if loc.Supi == nil || *loc.Supi != supi {
		t.Fatalf("supi not echoed: %v", loc.Supi)
	}

	// Unknown UE: the AMF's 404 surfaces as the GMLC's 404.
	body = []byte(`{"externalClientType":"EMERGENCY_SERVICES","supi":"imsi-001019999999999"}`)
	resp2, err := http.Post("http://"+gmlcApp.SBIAddr()+"/ngmlc-loc/v1/provide-location",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST provide-location (unknown): %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown UE: status %d, want 404", resp2.StatusCode)
	}
}
