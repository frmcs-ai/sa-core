// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package af_test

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

	"github.com/makemytechnology/mmt-studio-core/nf/af"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf"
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

func startAF(t *testing.T, pcfEP, udsfEP string) (*af.App, func()) {
	t.Helper()
	app, err := af.NewWithDeps(pcfEP, udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("af.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// TestAF_PolicyAuthorization_CreateDelete_Failover stands up
// Valkey → UDSF → PCF → AF and drives the AF's northbound trigger
// through Npcf_PolicyAuthorization (TS 29.514 §4.2.2 Create, §4.2.4
// Delete):
//
//   - The AF trigger creates a PCF app-session and persists its
//     AF-local record; returns 201 + Location.
//   - The north-star sub-test: AF replica A dies; a SECOND AF replica
//     (same UDSF, same PCF) serves the Delete — driving the PCF
//     app-session teardown from the UDSF-held record. Proof the AF
//     session lives in UDSF, not the pod.
//   - Delete of an unknown afSessionId is 404.
func TestAF_PolicyAuthorization_CreateDelete_Failover(t *testing.T) {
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

	// PCF (Npcf_PolicyAuthorization server) on the same UDSF.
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

	afA, stopA := startAF(t, pcfEP, udsfEP)

	// --- Create on AF replica A ----------------------------------------
	reqBody := map[string]any{
		"notifUri":  "http://af.test/callbacks/qos",
		"afAppId":   "voip-app",
		"supi":      "imsi-001010000000001",
		"dnn":       "internet",
		"snssai":    map[string]any{"sst": 1, "sd": "010203"},
		"mediaType": "AUDIO",
		"marBwUl":   "10 Mbps",
		"marBwDl":   "10 Mbps",
		// A per-media flow (5-tuple): the AF renders it into a
		// MediaSubComponent fDescs IPFilterRule, so the REAL PCF's
		// dynamic PCC-rule derivation path is exercised end-to-end
		// (the PCF indexes and re-derives on this create).
		"flows": []map[string]any{{
			"proto": 17, "src": "198.51.100.10", "srcPort": "5004",
			"dst": "10.60.0.1", "dstPort": "20000",
			"marBwUl": "64 Kbps", "marBwDl": "64 Kbps",
		}},
	}
	raw, _ := json.Marshal(reqBody)
	resp, err := http.Post("http://"+afA.SBIAddr()+"/naf-session/v1/sessions",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST sessions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST sessions: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("POST sessions: no Location header")
	}
	afSessionID := loc[strings.LastIndex(loc, "/")+1:]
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
	afB, stopB := startAF(t, pcfEP, udsfEP)
	defer stopB()

	// Update the media QoS on replica B (TS 29.514 §4.2.3, PATCH to PCF).
	updBody, _ := json.Marshal(map[string]any{"mediaType": "VIDEO", "marBwUl": "20 Mbps", "marBwDl": "20 Mbps"})
	updURL := "http://" + afB.SBIAddr() + "/naf-session/v1/sessions/" + afSessionID + "/update"
	updResp, err := http.Post(updURL, "application/json", bytes.NewReader(updBody))
	if err != nil {
		t.Fatalf("POST update: %v", err)
	}
	_ = updResp.Body.Close()
	if updResp.StatusCode != http.StatusOK {
		t.Fatalf("POST update on replica B: status %d, want 200 (af-session + PCF app-session must come from UDSF)", updResp.StatusCode)
	}

	delURL := "http://" + afB.SBIAddr() + "/naf-session/v1/sessions/" + afSessionID + "/delete"
	delResp, err := http.Post(delURL, "application/json", nil)
	if err != nil {
		t.Fatalf("POST delete: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST delete on replica B: status %d, want 204 (af-session must come from UDSF)", delResp.StatusCode)
	}

	// --- Delete again → 404 --------------------------------------------
	delResp2, err := http.Post(delURL, "application/json", nil)
	if err != nil {
		t.Fatalf("POST delete (2nd): %v", err)
	}
	_ = delResp2.Body.Close()
	if delResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("POST delete (2nd): status %d, want 404", delResp2.StatusCode)
	}
}
