// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nsacf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnsacf_nsac"
	"github.com/makemytechnology/mmt-studio-core/nf/nsacf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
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

func startNSACF(t *testing.T, maxUEs int, udsfEP string) (*nsacf.App, func()) {
	t.Helper()
	app, err := nsacf.NewWithDeps(maxUEs, udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("nsacf.NewWithDeps: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

func startNSACFWithPDUMax(t *testing.T, maxPDUs int, udsfEP string) (*nsacf.App, func()) {
	t.Helper()
	app, err := nsacf.New(nsacf.Config{
		MaxUEsPerSlice:  1024,
		MaxPDUsPerSlice: maxPDUs,
		UDSF: state.Config{
			Endpoint: udsfEP, APIVersion: "v1",
			RequestTimeout: 5 * time.Second, DialTimeout: 2 * time.Second, IdleConnTimeout: 10 * time.Second,
		},
		SBIAddr: "127.0.0.1:0", ProbeAddr: "127.0.0.1:0", MetricsAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("nsacf.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, func() { cancel(); <-done }
}

// updatePDUs posts a NumOfPDUsUpdate for one UE + PDU-session + one
// S-NSSAI operation and returns whether the S-NSSAI was rejected.
func updatePDUs(t *testing.T, sbiAddr, supi string, pduSessionID int, flag string) (rejected bool) {
	t.Helper()
	req := gen.PduACRequestData{
		PduACRequestInfo: []gen.PduACRequestInfo{{
			Supi:         supi,
			AnType:       gen.AccessType("3GPP_ACCESS"),
			PduSessionId: pduSessionID,
			AcuOperationList: []gen.AcuOperationItem{{
				UpdateFlag: gen.AcuFlag(flag),
				Snssai:     common.Snssai{Sst: 1, Sd: &sd},
			}},
		}},
	}
	raw, _ := json.Marshal(req)
	resp, err := http.Post("http://"+sbiAddr+"/nnsacf-nsac/v1/slices/pdus",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST slices/pdus: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("NumOfPDUsUpdate: status %d, want 200", resp.StatusCode)
	}
	var out gen.PduACResponseData
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode PduACResponseData: %v", err)
	}
	return out.AcuFailureList != nil && len(*out.AcuFailureList) > 0
}

// TestNSACF_NumOfPDUs_Ceiling_Failover mirrors the UE-count test for
// the PDU-session admission operation (TS 29.536 §5.2.2.3): fill the
// slice to a ceiling of 2 PDU sessions, prove a peer replica still
// rejects a third from the UDSF counter, and that DECREASE frees a slot.
func TestNSACF_NumOfPDUs_Ceiling_Failover(t *testing.T) {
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

	a, stopA := startNSACFWithPDUMax(t, 2, udsfEP)

	const supi = "imsi-001010000000010"
	if updatePDUs(t, a.SBIAddr(), supi, 1, "INCREASE") {
		t.Fatal("PDU #1 rejected but slice was empty")
	}
	// Same (SUPI, PDU-session) is idempotent.
	if updatePDUs(t, a.SBIAddr(), supi, 1, "INCREASE") {
		t.Fatal("re-INCREASE of the same PDU session was rejected")
	}
	if updatePDUs(t, a.SBIAddr(), supi, 2, "INCREASE") {
		t.Fatal("PDU #2 rejected but slice had room (dedup must not count PDU #1 twice)")
	}

	// North-star: replica A dies with the slice full; replica B rejects.
	stopA()
	b, stopB := startNSACFWithPDUMax(t, 2, udsfEP)
	defer stopB()

	if !updatePDUs(t, b.SBIAddr(), supi, 3, "INCREASE") {
		t.Fatal("PDU #3 admitted past the ceiling on replica B — counter did not survive failover")
	}
	if updatePDUs(t, b.SBIAddr(), supi, 1, "DECREASE") {
		t.Fatal("DECREASE reported as a rejection")
	}
	if updatePDUs(t, b.SBIAddr(), supi, 3, "INCREASE") {
		t.Fatal("PDU #3 rejected after a slot was freed")
	}
}

var sd = "010203"

// updateUEs posts a NumOfUEsUpdate for one UE + one S-NSSAI operation
// and returns whether the S-NSSAI was rejected (present in the failure
// list).
func updateUEs(t *testing.T, sbiAddr, supi, flag string) (rejected bool) {
	t.Helper()
	req := gen.UeACRequestData{
		UeACRequestInfo: []gen.UeACRequestInfo{{
			Supi: supi,
			AcuOperationList: []gen.AcuOperationItem{{
				UpdateFlag: gen.AcuFlag(flag),
				Snssai:     common.Snssai{Sst: 1, Sd: &sd},
			}},
		}},
	}
	raw, _ := json.Marshal(req)
	resp, err := http.Post("http://"+sbiAddr+"/nnsacf-nsac/v1/slices/ues",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST slices/ues: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("NumOfUEsUpdate: status %d, want 200", resp.StatusCode)
	}
	var out gen.UeACResponseData
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode UeACResponseData: %v", err)
	}
	return out.AcuFailureList != nil && len(*out.AcuFailureList) > 0
}

// TestNSACF_NumOfUEs_Ceiling_Failover stands up Valkey → UDSF → NSACF
// with a per-slice ceiling of 2 and drives Nnsacf_NSAC NumOfUEsUpdate
// (TS 29.536 §5.2.2.2):
//
//   - Two INCREASE requests fill the slice to capacity.
//   - The north-star sub-test: replica A dies with the slice full; a
//     SECOND replica reads the counter from UDSF and REJECTS a third
//     UE (no double-admission past the maximum) — proof the admission
//     ceiling is enforced from UDSF, not pod-local memory.
//   - A DECREASE on replica B frees a slot; the next INCREASE is
//     admitted.
func TestNSACF_NumOfUEs_Ceiling_Failover(t *testing.T) {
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

	nsacfA, stopA := startNSACF(t, 2, udsfEP)

	// --- Fill the slice to capacity on replica A -----------------------
	if updateUEs(t, nsacfA.SBIAddr(), "imsi-001010000000001", "INCREASE") {
		t.Fatal("UE #1 was rejected but the slice was empty")
	}
	// Re-admitting the SAME UE is idempotent — the NSACF counts distinct
	// UEs, so this must NOT consume a second slot.
	if updateUEs(t, nsacfA.SBIAddr(), "imsi-001010000000001", "INCREASE") {
		t.Fatal("re-INCREASE of an already-admitted UE was rejected")
	}
	if updateUEs(t, nsacfA.SBIAddr(), "imsi-001010000000002", "INCREASE") {
		t.Fatal("UE #2 was rejected but the slice had room (dedup must not count UE #1 twice)")
	}

	// --- North-star: replica A dies with the slice full; replica B
	//     must still reject a third UE (counter lives in UDSF) ----------
	stopA()
	nsacfB, stopB := startNSACF(t, 2, udsfEP)
	defer stopB()

	if !updateUEs(t, nsacfB.SBIAddr(), "imsi-001010000000003", "INCREASE") {
		t.Fatal("UE #3 was admitted past the ceiling on replica B — the counter did not survive failover (double-admission)")
	}

	// --- DECREASE frees a slot; the next INCREASE is admitted ----------
	if updateUEs(t, nsacfB.SBIAddr(), "imsi-001010000000001", "DECREASE") {
		t.Fatal("DECREASE was reported as a rejection")
	}
	if updateUEs(t, nsacfB.SBIAddr(), "imsi-001010000000003", "INCREASE") {
		t.Fatal("UE #3 was rejected after a slot was freed")
	}
}
