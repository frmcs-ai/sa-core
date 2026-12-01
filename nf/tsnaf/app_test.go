// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package tsnaf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/makemytechnology/mmt-studio-core/nf/pcf"
	"github.com/makemytechnology/mmt-studio-core/nf/tsnaf"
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

func writePolicy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "sm-policy.yaml")
	body := `
default:
  sessAmbr: { uplink: "100 Mbps", downlink: "500 Mbps" }
  qos: { fiveQi: 9, arpLevel: 8 }
  offline: true
rules:
  - dnn: internet
    snssai: { sst: 1, sd: "010203" }
    sessAmbr: { uplink: "200 Mbps", downlink: "1 Gbps" }
    qos: { fiveQi: 9, arpLevel: 6 }
    online: true
    offline: true
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return path
}

func startTSNAF(t *testing.T, pcfEP, udsfEP string) (*tsnaf.App, func()) {
	t.Helper()
	app, err := tsnaf.NewWithDeps(pcfEP, udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tsnaf.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// TestTSNAF_Bridge_CreateDelete_Failover stands up Valkey → UDSF →
// PCF → TSN AF and drives the TSN bridge trigger through
// Npcf_PolicyAuthorization (TS 29.514 §4.2.2 Create, §4.2.4 Delete):
//
//   - CreateBridge opens a PCF app-session for the bridge port and
//     persists its record; returns 201 + Location.
//   - The north-star sub-test: TSN AF replica A dies; a SECOND replica
//     serves the DeleteBridge — driving the PCF app-session teardown
//     from the UDSF-held record. Proof the bridge session lives in
//     UDSF, not the pod.
//   - Delete of an unknown bridge is 404.
func TestTSNAF_Bridge_CreateDelete_Failover(t *testing.T) {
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

	pcfApp, err := pcf.NewWithDeps(writePolicy(t), udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pcf.NewWithDeps: %v", err)
	}
	pcfCtx, cancelPCF := context.WithCancel(context.Background())
	pcfDone := make(chan error, 1)
	go func() { pcfDone <- pcfApp.Run(pcfCtx) }()
	defer func() { cancelPCF(); <-pcfDone }()
	waitReady(t, pcfApp.ProbeAddr())
	pcfEP := "http://" + pcfApp.SBIAddr()

	tsnafA, stopA := startTSNAF(t, pcfEP, udsfEP)

	// --- CreateBridge on replica A -------------------------------------
	reqBody := map[string]any{
		"notifUri":   "http://tsnaf.test/callbacks/bridge",
		"bridgeId":   "bridge-7",
		"portNumber": 3,
		"supi":       "imsi-001010000000001",
		"dnn":        "internet",
		"marBwUl":    "50 Mbps",
		"marBwDl":    "50 Mbps",
	}
	raw, _ := json.Marshal(reqBody)
	resp, err := http.Post("http://"+tsnafA.SBIAddr()+"/ntsnaf-bridge/v1/bridges",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST bridges: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("CreateBridge: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("CreateBridge: no Location header")
	}
	bridgeSessionID := loc[strings.LastIndex(loc, "/")+1:]
	var created struct {
		PCFAppSessionID string `json:"pcfAppSessionId"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if created.PCFAppSessionID == "" {
		t.Fatal("create response: empty pcfAppSessionId (PCF app-session was not opened)")
	}

	// --- North-star: replica A dies; replica B serves Update + Delete --
	stopA()
	tsnafB, stopB := startTSNAF(t, pcfEP, udsfEP)
	defer stopB()

	// Re-authorise the bridge QoS on replica B (PATCH to the PCF).
	updBody, _ := json.Marshal(map[string]any{"marBwUl": "100 Mbps", "marBwDl": "100 Mbps"})
	updResp, err := http.Post("http://"+tsnafB.SBIAddr()+"/ntsnaf-bridge/v1/bridges/"+bridgeSessionID+"/update",
		"application/json", bytes.NewReader(updBody))
	if err != nil {
		t.Fatalf("POST bridge update: %v", err)
	}
	_ = updResp.Body.Close()
	if updResp.StatusCode != http.StatusOK {
		t.Fatalf("UpdateBridge on replica B: status %d, want 200 (bridge + PCF app-session must come from UDSF)", updResp.StatusCode)
	}

	delURL := "http://" + tsnafB.SBIAddr() + "/ntsnaf-bridge/v1/bridges/" + bridgeSessionID + "/delete"
	delResp, err := http.Post(delURL, "application/json", nil)
	if err != nil {
		t.Fatalf("POST delete: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DeleteBridge on replica B: status %d, want 204 (bridge session must come from UDSF)", delResp.StatusCode)
	}

	// --- Delete again → 404 --------------------------------------------
	delResp2, err := http.Post(delURL, "application/json", nil)
	if err != nil {
		t.Fatalf("POST delete (2nd): %v", err)
	}
	_ = delResp2.Body.Close()
	if delResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("DeleteBridge (2nd): status %d, want 404", delResp2.StatusCode)
	}
}
