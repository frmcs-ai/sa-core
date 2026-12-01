// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmlc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/ngmlc_location"
	"github.com/makemytechnology/mmt-studio-core/nf/gmlc"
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

func startGMLC(t *testing.T) (*gmlc.App, func()) {
	t.Helper()
	app, err := gmlc.NewWithDeps("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("gmlc.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

func provideLocation(t *testing.T, sbiAddr, supi string) gen.LocationDataExt {
	t.Helper()
	s := supi
	in := gen.InputData{
		ExternalClientType: gen.ExternalClientType("EMERGENCY_SERVICES"),
		Supi:               &s,
		SupportedGADShapes: &[]gen.SupportedGADShapes{"POINT"},
	}
	raw, _ := json.Marshal(in)
	resp, err := http.Post("http://"+sbiAddr+"/ngmlc-loc/v1/provide-location",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST provide-location: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST provide-location: status %d, want 200", resp.StatusCode)
	}
	var out gen.LocationDataExt
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode LocationDataExt: %v", err)
	}
	return out
}

func provideLocationStatus(t *testing.T, sbiAddr, supi string) int {
	t.Helper()
	s := supi
	in := gen.InputData{
		ExternalClientType: gen.ExternalClientType("EMERGENCY_SERVICES"),
		Supi:               &s,
		SupportedGADShapes: &[]gen.SupportedGADShapes{"POINT"},
	}
	raw, _ := json.Marshal(in)
	resp, err := http.Post("http://"+sbiAddr+"/ngmlc-loc/v1/provide-location",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST provide-location: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// An unconfigured GMLC must return the TS 29.515 §6.1.6.3 error path on
// every replica; it must not turn an identity into fabricated coordinates.
func TestGMLC_ProvideLocation_NoProducerFailsClosedAcrossReplicas(t *testing.T) {
	const supi = "imsi-001010000000001"

	gmlcA, stopA := startGMLC(t)
	if got := provideLocationStatus(t, gmlcA.SBIAddr(), supi); got != http.StatusInternalServerError {
		t.Fatalf("replica A status=%d, want 500", got)
	}

	stopA()
	gmlcB, stopB := startGMLC(t)
	defer stopB()
	if got := provideLocationStatus(t, gmlcB.SBIAddr(), supi); got != http.StatusInternalServerError {
		t.Fatalf("replica B status=%d, want 500", got)
	}
}
