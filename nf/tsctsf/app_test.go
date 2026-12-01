// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package tsctsf_test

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

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/ntsctsf_timesynchronization"
	"github.com/makemytechnology/mmt-studio-core/nf/tsctsf"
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

func startTSCTSF(t *testing.T, udsfEP string) (*tsctsf.App, func()) {
	t.Helper()
	app, err := tsctsf.NewWithDeps(udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tsctsf.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// TestTSCTSF_TimeSync_Lifecycle_Failover stands up Valkey → UDSF →
// TSCTSF and drives the Ntsctsf_TimeSynchronization subscription
// lifecycle (TS 29.565 §5.2.2.2 ConfigCreate, §5.2.2.7.2
// ConfigDelete):
//
//   - ConfigCreate returns 201 + Location.
//   - The north-star sub-test: replica A dies; a SECOND replica serves
//     the ConfigDelete for the subscription the first replica created
//     — proof the subscription lives in UDSF, not the pod.
//   - ConfigDelete of an unknown subscription is 404.
func TestTSCTSF_TimeSync_Lifecycle_Failover(t *testing.T) {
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

	tsctsfA, stopA := startTSCTSF(t, udsfEP)

	// --- ConfigCreate on replica A -------------------------------------
	cfg := gen.TimeSyncExposureSubsc{
		Dnn:          "internet",
		SubsNotifUri: "http://af.test/callbacks/timesync",
		Supis:        &[]string{"imsi-001010000000001"},
	}
	raw, _ := json.Marshal(cfg)
	resp, err := http.Post("http://"+tsctsfA.SBIAddr()+"/ntsctsf-time-sync/v1/subscriptions",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST subscriptions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ConfigCreate: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("ConfigCreate: no Location header")
	}
	subID := loc[strings.LastIndex(loc, "/")+1:]

	// --- Also create a TSC app-session (QoSandTSCAssistance §5.3.2.2) --
	tscBody, _ := json.Marshal(map[string]any{"afId": "tsn-app-1", "dnn": "internet"})
	tscResp, err := http.Post("http://"+tsctsfA.SBIAddr()+"/ntsctsf-qos-tscai/v1/tsc-appsessions",
		"application/json", bytes.NewReader(tscBody))
	if err != nil {
		t.Fatalf("POST tsc-appsessions: %v", err)
	}
	if tscResp.StatusCode != http.StatusCreated {
		_ = tscResp.Body.Close()
		t.Fatalf("TscCreate: status %d, want 201", tscResp.StatusCode)
	}
	tscLoc := tscResp.Header.Get("Location")
	_ = tscResp.Body.Close()
	tscID := tscLoc[strings.LastIndex(tscLoc, "/")+1:]

	// --- North-star: replica A dies; replica B serves both Deletes -----
	stopA()
	tsctsfB, stopB := startTSCTSF(t, udsfEP)
	defer stopB()

	// TSC app-session delete on replica B (from UDSF).
	tscDel, err := http.Post("http://"+tsctsfB.SBIAddr()+"/ntsctsf-qos-tscai/v1/tsc-appsessions/"+tscID+"/delete",
		"application/json", nil)
	if err != nil {
		t.Fatalf("POST tsc delete: %v", err)
	}
	_ = tscDel.Body.Close()
	if tscDel.StatusCode != http.StatusNoContent {
		t.Fatalf("TscDelete on replica B: status %d, want 204 (TSC session must come from UDSF)", tscDel.StatusCode)
	}

	delURL := "http://" + tsctsfB.SBIAddr() + "/ntsctsf-time-sync/v1/subscriptions/" + subID
	dreq, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	dresp, err := http.DefaultClient.Do(dreq)
	if err != nil {
		t.Fatalf("DELETE subscription: %v", err)
	}
	_ = dresp.Body.Close()
	if dresp.StatusCode != http.StatusNoContent {
		t.Fatalf("ConfigDelete on replica B: status %d, want 204 (subscription must come from UDSF)", dresp.StatusCode)
	}

	// --- ConfigDelete again → 404 --------------------------------------
	dreq2, _ := http.NewRequest(http.MethodDelete, delURL, nil)
	dresp2, err := http.DefaultClient.Do(dreq2)
	if err != nil {
		t.Fatalf("DELETE (2nd): %v", err)
	}
	_ = dresp2.Body.Close()
	if dresp2.StatusCode != http.StatusNotFound {
		t.Fatalf("ConfigDelete (2nd): status %d, want 404", dresp2.StatusCode)
	}
}
