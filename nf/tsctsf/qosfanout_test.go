// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package tsctsf_test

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

	"github.com/makemytechnology/mmt-studio-core/nf/pcf"
	"github.com/makemytechnology/mmt-studio-core/nf/tsctsf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

func writeSMPolicy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "sm-policy.yaml")
	body := `
default:
  sessAmbr: { uplink: "100 Mbps", downlink: "500 Mbps" }
  qos: { fiveQi: 9, arpLevel: 8 }
  offline: true
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return path
}

func startTSCTSFWithPCF(t *testing.T, udsfEP, pcfEP string) (*tsctsf.App, func()) {
	t.Helper()
	app, err := tsctsf.NewWithDepsPCF(udsfEP, pcfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tsctsf.NewWithDepsPCF: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// tscCreate posts a TSC app-session and returns the TSCTSF session id
// (from Location) and the PCF app-session id it fanned out into
// (read back from the UDSF record — the response body stays
// spec-shaped, so the binding is verified where it lives).
func tscCreate(t *testing.T, ctx context.Context, sbiAddr string, sc *state.Client) (tscID, pcfID string) {
	t.Helper()
	reqBody := map[string]any{
		"afId":       "af-tsn-1",
		"dnn":        "internet",
		"snssai":     map[string]any{"sst": 1, "sd": "010203"},
		"ueIpv4Addr": "10.60.0.7",
	}
	raw, _ := json.Marshal(reqBody)
	resp, err := http.Post("http://"+sbiAddr+"/ntsctsf-qos-tscai/v1/tsc-appsessions",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST tsc-appsessions: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("TscCreate: status %d, want 201", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("TscCreate: no Location header")
	}
	tscID = loc[strings.LastIndex(loc, "/")+1:]

	rec, err := sc.GetRecord(ctx, "tsctsf", "tsc-appsessions", tscID)
	if err != nil {
		t.Fatalf("UDSF tsc-appsession record: %v", err)
	}
	var sess struct {
		PCFAppSessID string `json:"pcfAppSessId"`
	}
	if err := json.Unmarshal(rec.Body, &sess); err != nil {
		t.Fatalf("decode tsc-appsession record: %v", err)
	}
	if sess.PCFAppSessID == "" {
		t.Fatal("tsc-appsession record: empty pcfAppSessId — PCF fan-out did not happen")
	}
	return tscID, sess.PCFAppSessID
}

// pcfDeleteStatus drives Npcf_PolicyAuthorization Delete directly and
// returns the HTTP status — 204 proves the app-session existed, 404
// that it is gone.
func pcfDeleteStatus(t *testing.T, pcfEP, appSessionID string) int {
	t.Helper()
	resp, err := http.Post(pcfEP+"/npcf-policyauthorization/v1/app-sessions/"+appSessionID+"/delete",
		"application/json", nil)
	if err != nil {
		t.Fatalf("PCF direct delete: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestTSCTSF_TscQoS_PCFFanout_Failover proves the TSCTSF→PCF TSC-QoS
// fan-out (TS 29.565 §5.3 acting as AF over TS 29.514):
//
//   - TscCreate opens a PCF Individual Application Session Context and
//     persists its id in the UDSF session record.
//   - North-star: replica A dies; replica B serves the TscDelete and
//     tears down the PCF app-session from the UDSF-held id — the
//     TSCTSF↔PCF binding survives the pod.
func TestTSCTSF_TscQoS_PCFFanout_Failover(t *testing.T) {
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

	pcfApp, err := pcf.NewWithDeps(writeSMPolicy(t), udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pcf.NewWithDeps: %v", err)
	}
	pcfCtx, cancelPCF := context.WithCancel(context.Background())
	pcfDone := make(chan error, 1)
	go func() { pcfDone <- pcfApp.Run(pcfCtx) }()
	defer func() { cancelPCF(); <-pcfDone }()
	waitReady(t, pcfApp.ProbeAddr())
	pcfEP := "http://" + pcfApp.SBIAddr()

	sc, err := state.New(state.Config{
		Endpoint: udsfEP, APIVersion: "v1",
		RequestTimeout: 3 * time.Second, DialTimeout: 2 * time.Second, IdleConnTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	if err := sc.Start(ctx); err != nil {
		t.Fatalf("state.Start: %v", err)
	}
	defer sc.Stop(ctx)

	tsctsfA, stopA := startTSCTSFWithPCF(t, udsfEP, pcfEP)

	// Session 1: prove the PCF side really exists after TscCreate — a
	// direct PCF delete of the fanned-out id answers 204.
	_, pcfID1 := tscCreate(t, ctx, tsctsfA.SBIAddr(), sc)
	if st := pcfDeleteStatus(t, pcfEP, pcfID1); st != http.StatusNoContent {
		t.Fatalf("PCF app-session %s: direct delete status %d, want 204 (fan-out did not create it)", pcfID1, st)
	}

	// Session 2: the north-star. Replica A creates, dies; replica B
	// serves TscDelete from the UDSF record and tears down the PCF side.
	tscID2, pcfID2 := tscCreate(t, ctx, tsctsfA.SBIAddr(), sc)
	stopA()
	tsctsfB, stopB := startTSCTSFWithPCF(t, udsfEP, pcfEP)
	defer stopB()

	delResp, err := http.Post(
		"http://"+tsctsfB.SBIAddr()+"/ntsctsf-qos-tscai/v1/tsc-appsessions/"+tscID2+"/delete",
		"application/json", nil)
	if err != nil {
		t.Fatalf("POST tsc delete on replica B: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("TscDelete on replica B: status %d, want 204", delResp.StatusCode)
	}
	// The PCF app-session must be gone — replica B deleted it using
	// the UDSF-held id.
	if st := pcfDeleteStatus(t, pcfEP, pcfID2); st != http.StatusNotFound {
		t.Fatalf("PCF app-session %s: direct delete status %d, want 404 (replica B should have torn it down)", pcfID2, st)
	}
}
