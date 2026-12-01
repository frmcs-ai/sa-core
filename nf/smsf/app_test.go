// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smsf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmsf_smservice"
	"github.com/makemytechnology/mmt-studio-core/nf/smsf"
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

func startSMSF(t *testing.T, udsfEP string) (*smsf.App, func()) {
	t.Helper()
	app, err := smsf.NewWithDeps(udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("smsf.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// TestSMSF_SMService_Lifecycle_Failover stands up Valkey → UDSF →
// SMSF and drives the Nsmsf_SMService UE-context lifecycle
// (TS 29.540 §5.2.2.2 Activate, §5.2.2.4 UplinkSMS, §5.2.2.3
// Deactivate):
//
//   - Activate PUTs the UE Context (201 + Location).
//   - The north-star sub-test: replica A dies; a SECOND replica serves
//     UplinkSMS + Deactivate for the SUPI-keyed context the first
//     replica created — proof the context lives in UDSF, not the pod.
//   - Deactivate of an unknown context is 404.
func TestSMSF_SMService_Lifecycle_Failover(t *testing.T) {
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

	smsfA, stopA := startSMSF(t, udsfEP)

	const supi = "imsi-001010000000001"
	base := "/nsmsf-sms/v2/ue-contexts/" + supi

	// --- Activate on replica A -----------------------------------------
	amfId := uuid.New()
	data := gen.UeSmsContextData{AccessType: gen.AccessType("3GPP_ACCESS"), AmfId: amfId}
	raw, _ := json.Marshal(data)
	req, _ := http.NewRequest(http.MethodPut, "http://"+smsfA.SBIAddr()+base, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT ue-contexts: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("Activate: status %d, want 201", resp.StatusCode)
	}

	// --- North-star: replica A dies; replica B serves the rest ---------
	stopA()
	smsfB, stopB := startSMSF(t, udsfEP)
	defer stopB()

	// UplinkSMS on B (context must come from UDSF). Carry a real MO
	// relay payload — RP-DATA → SMS-SUBMIT to "+123" with 8-bit "Hi" —
	// so the SMSF decodes the NAS-SMS stack (TS 24.011 / TS 23.040).
	relay := []byte{
		0x00, 0x42, 0x00, 0x00, 0x0B,
		0x01, 0x00, 0x03, 0x91, 0x21, 0xF3, 0x00, 0x04, 0x02, 0x48, 0x69,
	}
	rec, _ := json.Marshal(gen.SmsRecordData{SmsRecordId: "rec-1", SmsPayload: &relay})
	up, err := http.Post("http://"+smsfB.SBIAddr()+base+"/sendsms", "application/json", bytes.NewReader(rec))
	if err != nil {
		t.Fatalf("POST sendsms: %v", err)
	}
	_ = up.Body.Close()
	if up.StatusCode != http.StatusNoContent {
		t.Fatalf("UplinkSMS on replica B: status %d, want 204 (context must come from UDSF)", up.StatusCode)
	}

	// Deactivate on B.
	dreq, _ := http.NewRequest(http.MethodDelete, "http://"+smsfB.SBIAddr()+base, nil)
	dresp, err := http.DefaultClient.Do(dreq)
	if err != nil {
		t.Fatalf("DELETE ue-contexts: %v", err)
	}
	_ = dresp.Body.Close()
	if dresp.StatusCode != http.StatusNoContent {
		t.Fatalf("Deactivate on replica B: status %d, want 204", dresp.StatusCode)
	}

	// --- Deactivate again → 404 ----------------------------------------
	dreq2, _ := http.NewRequest(http.MethodDelete, "http://"+smsfB.SBIAddr()+base, nil)
	dresp2, err := http.DefaultClient.Do(dreq2)
	if err != nil {
		t.Fatalf("DELETE (2nd): %v", err)
	}
	_ = dresp2.Body.Close()
	if dresp2.StatusCode != http.StatusNotFound {
		t.Fatalf("Deactivate (2nd): status %d, want 404", dresp2.StatusCode)
	}
}
