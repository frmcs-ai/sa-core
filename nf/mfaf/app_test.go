// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package mfaf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nmfaf_3dadatamanagement"
	"github.com/makemytechnology/mmt-studio-core/nf/mfaf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
)

func startValkey(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	req := testcontainers.ContainerRequest{
		Image:        "valkey/valkey:7-alpine",
		ExposedPorts: []string{"6379/tcp"},
		WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		t.Skipf("skip: cannot start valkey: %v", err)
	}
	host, _ := c.Host(ctx)
	port, _ := c.MappedPort(ctx, "6379")
	return host + ":" + port.Port(), func() { _ = testcontainers.TerminateContainer(c) }
}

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
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("probe never became ready")
}

func startMFAF(t *testing.T, udsfEP string) (*mfaf.App, func()) {
	t.Helper()
	app, err := mfaf.NewWithDeps(udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mfaf.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// TestMFAF_Configuration_Failover stands up Valkey → UDSF →
// TSCTSF and drives the Nmfaf_3daDataManagement configuration
// lifecycle (TS 29.565 §5.2.2.2 Configure, §5.2.2.7.2
// Deconfigure):
//
//   - Configure returns 201 + Location.
//   - The north-star sub-test: replica A dies; a SECOND replica serves
//     the Deconfigure for the subscription the first replica created
//     — proof the subscription lives in UDSF, not the pod.
//   - Deconfigure of an unknown subscription is 404.
func TestMFAF_Configuration_Failover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	valkeyEP, downVK := startValkey(t, ctx)
	defer downVK()

	udsfApp, err := udsf.NewWithValkey(valkeyEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udsf.NewWithValkey: %v", err)
	}
	udsfCtx, cancelUDSF := context.WithCancel(context.Background())
	udsfDone := make(chan error, 1)
	go func() { udsfDone <- udsfApp.Run(udsfCtx) }()
	defer func() { cancelUDSF(); <-udsfDone }()
	waitReady(t, udsfApp.ProbeAddr())
	udsfEP := "http://" + udsfApp.SBIAddr()

	mfafA, stopA := startMFAF(t, udsfEP)

	// --- Configure on replica A -------------------------------------
	cfg := gen.MfafConfiguration{
		MessageConfigurations: []gen.MessageConfiguration{{
			CorreId:         "corr-1",
			NotificationURI: strptr("http://consumer.test/notify"),
		}},
	}
	raw, _ := json.Marshal(cfg)
	resp, err := http.Post("http://"+mfafA.SBIAddr()+"/nmfaf-3dadatamanagement/v1/configurations",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST subscriptions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Configure: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("Configure: no Location header")
	}
	subID := loc[strings.LastIndex(loc, "/")+1:]

	// --- North-star: replica A dies; replica B serves Deconfigure -----
	stopA()
	mfafB, stopB := startMFAF(t, udsfEP)
	defer stopB()

	delURL := "http://" + mfafB.SBIAddr() + "/nmfaf-3dadatamanagement/v1/configurations/" + subID
	dreq, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	dresp, err := http.DefaultClient.Do(dreq)
	if err != nil {
		t.Fatalf("DELETE subscription: %v", err)
	}
	_ = dresp.Body.Close()
	if dresp.StatusCode != http.StatusNoContent {
		t.Fatalf("Deconfigure on replica B: status %d, want 204 (subscription must come from UDSF)", dresp.StatusCode)
	}

	// --- Deconfigure again → 404 --------------------------------------
	dreq2, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	dresp2, err := http.DefaultClient.Do(dreq2)
	if err != nil {
		t.Fatalf("DELETE (2nd): %v", err)
	}
	_ = dresp2.Body.Close()
	if dresp2.StatusCode != http.StatusNotFound {
		t.Fatalf("Deconfigure (2nd): status %d, want 404", dresp2.StatusCode)
	}
}

func strptr(s string) *string { return &s }
