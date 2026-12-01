// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// app_ulcl_test.go — the AF→PCF→SMF traffic-influence chain at the
// app level (TS 23.502 §4.3.6 → TS 23.501 §5.6.4.2) against a real
// PCF / AF / UDSF / Postgres and TWO emulated UPFs (the anchor and a
// local PSA at DNAI "edge-1"):
//
//	establish → AF northbound session with routing (dnai=edge-1,
//	SDF-associated) → Npcf_PolicyAuthorization afRoutReq → PCF derives
//	the routing-only PCC rule (refTcData → traffContDecs.routeToLocs)
//	→ UpdateNotify → the SMF inserts the ULCL: anchor gets the
//	N9-allocating DL PDR + the SDF-filtered breakout FAR toward the
//	local PSA's N9 F-TEID; the local UPF gets the PSA2 session whose
//	DL FAR targets the anchor's N9 F-TEID. NO N1 is sent (§5.6.4.2:
//	"The UE is unaware of the traffic diversion by the UL CL").
//	AF session delete tears both legs down.
package smf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/nf/af"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf"
	"github.com/makemytechnology/mmt-studio-core/nf/smf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
	"github.com/makemytechnology/mmt-studio-core/platform/db"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// freePort reserves an ephemeral TCP port and returns "127.0.0.1:p".
// The SMF's NotificationBase must be known BEFORE start (it is handed
// to the PCF at SM-policy creation), so the e2e binds the SBI to a
// pre-picked port instead of :0.
func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// startSMFWithULCL is startSMF plus a fixed SBI port (reachable
// NotificationBase for the PCF's UpdateNotify) and one local PSA.
func startSMFWithULCL(t *testing.T, dsn, udsfEP, pcfEP, amfEP, upfAddr, psaAddr string) (*smf.App, string, func()) {
	t.Helper()
	t.Setenv(db.MigrateDSNEnv, dsn)
	sbiAddr := freePort(t)
	app, err := smf.New(smf.Config{
		DefaultQFI:       1,
		DB:               db.Config{DSN: dsn, MaxConns: 4, MinConns: 1, ConnectTimeout: 5 * time.Second, HealthCheckPeriod: 5 * time.Second},
		UDSF:             state.Config{Endpoint: udsfEP, APIVersion: "v1", RequestTimeout: 5 * time.Second, DialTimeout: 2 * time.Second, IdleConnTimeout: 10 * time.Second},
		UECIDR:           "10.45.0.0/24",
		UPFN4Addr:        upfAddr,
		N4NodeID:         "127.0.0.1",
		LocalPSAs:        []smf.LocalPSAConfig{{DNAI: "edge-1", N4Addr: psaAddr, NetworkInstance: "edge-dn"}},
		PCFEndpoint:      pcfEP,
		AMFCommEndpoint:  amfEP,
		SBIAddr:          sbiAddr,
		ProbeAddr:        "127.0.0.1:0",
		MetricsAddr:      "127.0.0.1:0",
		NotificationBase: "http://" + sbiAddr,
	})
	if err != nil {
		t.Fatalf("smf.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	waitReady(t, app.ProbeAddr())
	return app, "http://" + sbiAddr, func() { cancel(); <-done }
}

func TestSMF_ULCL_AFTrafficInfluenceE2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	dsn, downPG := startPostgres(t, ctx)
	defer downPG()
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

	anchorUPF, anchorAddr := startFakeUPF(t)
	psaUPF, psaAddr := startFakeUPF(t)
	amfSrv, n1n2Ch := startFakeAMF(t)

	_, base, stop := startSMFWithULCL(t, dsn, udsfEP, pcfEP, amfSrv.URL, anchorAddr, psaAddr)
	defer stop()

	afApp, err := af.NewWithDeps(pcfEP, udsfEP, "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("af.NewWithDeps: %v", err)
	}
	afCtx, cancelAF := context.WithCancel(context.Background())
	afDone := make(chan error, 1)
	go func() { afDone <- afApp.Run(afCtx) }()
	defer func() { cancelAF(); <-afDone }()
	waitReady(t, afApp.ProbeAddr())
	afBase := "http://" + afApp.SBIAddr()

	// --- 1. Establish the PDU session (single anchor) ---------------------
	const supi = "imsi-001010000000007"
	const psi = 5
	createJSON, _ := json.Marshal(map[string]any{
		"supi":               supi,
		"pduSessionId":       psi,
		"dnn":                "internet",
		"sNssai":             map[string]any{"sst": 1, "sd": "010203"},
		"servingNfId":        "9f7d5a3c-1b2e-4d6f-8a90-123456789abc",
		"servingNetwork":     map[string]any{"mcc": "001", "mnc": "01"},
		"anType":             "3GPP_ACCESS",
		"ratType":            "NR",
		"requestType":        "INITIAL_REQUEST",
		"smContextStatusUri": "http://amf.test/callbacks/sm-context-status/7",
		"n1SmMsg":            map[string]any{"contentId": "n1SmMsg"},
	})
	ct, body, err := sbi.BuildRelated(createJSON, []sbi.BinaryPart{
		{ContentID: "n1SmMsg", ContentType: sbi.ContentType5GNAS, Body: buildEstablishmentRequest(t, psi, 1)},
	})
	if err != nil {
		t.Fatalf("build multipart: %v", err)
	}
	resp, err := http.Post(base+"/nsmf-pdusession/v1/sm-contexts", ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST sm-contexts: %v", err)
	}
	if resp.StatusCode != http.StatusCreated {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(resp.Body)
		t.Fatalf("POST sm-contexts: status %d, want 201 (body: %s)", resp.StatusCode, raw.String())
	}
	_ = resp.Body.Close()
	_ = waitN1N2(t, n1n2Ch, "establishment accept") // drain the ACCEPT

	// The local PSA is untouched by a single-anchor establishment.
	psaUPF.mu.Lock()
	psaSessions := len(psaUPF.pdrs)
	psaUPF.mu.Unlock()
	if psaSessions != 0 {
		t.Fatalf("local PSA saw %d PDRs before any routing request", psaSessions)
	}

	// --- 2. AF traffic-influence session (routing-only, SDF-associated) ---
	afReq, _ := json.Marshal(map[string]any{
		"notifUri": "http://af.test/cb",
		"afAppId":  "edge-app",
		"supi":     supi,
		"dnn":      "internet",
		"snssai":   map[string]any{"sst": 1, "sd": "010203"},
		"flows":    []map[string]any{{"src": "10.60.7.0/24"}},
		"routing":  map[string]any{"dnai": "edge-1", "routeProfId": "edge-profile-1"},
	})
	afResp, err := http.Post(afBase+"/naf-session/v1/sessions", "application/json", bytes.NewReader(afReq))
	if err != nil {
		t.Fatalf("POST af session: %v", err)
	}
	afBody := new(bytes.Buffer)
	_, _ = afBody.ReadFrom(afResp.Body)
	_ = afResp.Body.Close()
	if afResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST af session: status %d, want 201 (body: %s)", afResp.StatusCode, afBody.String())
	}
	loc := afResp.Header.Get("Location")
	afSessionID := loc[strings.LastIndex(loc, "/")+1:]

	// --- 3. The ULCL is inserted, invisibly to the UE ---------------------
	// TS 23.501 §5.6.4.2: no N1 for a routing-only decision.
	select {
	case c := <-n1n2Ch:
		t.Fatalf("routing-only AF request triggered an N1N2 transfer (n1=%d bytes); ULCL must be UE-invisible", len(c.N1))
	case <-time.After(2 * time.Second):
	}

	// Anchor leg: the CH=1 DL PDR (N9 allocation → fake TEID 0xC001)
	// and the SDF-filtered breakout PDR + FAR toward the PSA's N9.
	anchorUPF.mu.Lock()
	anchorModPDRs := append([]pfcp.CreatePDR(nil), anchorUPF.modPDRs...)
	anchorModFARs := append([]pfcp.CreateFAR(nil), anchorUPF.modFARs...)
	anchorUPF.mu.Unlock()
	if len(anchorModPDRs) != 2 {
		t.Fatalf("anchor modification Create PDRs = %d, want 2 (DL + breakout)", len(anchorModPDRs))
	}
	dlPDR, ulPDR := anchorModPDRs[0], anchorModPDRs[1]
	if dlPDR.PDRID.Value != 301 || dlPDR.PDI.FTEID == nil || !dlPDR.PDI.FTEID.CH ||
		dlPDR.PDI.SourceInterface.Value != pfcp.SourceInterfaceCore {
		t.Fatalf("anchor DL PDR = %+v, want PDR 301 CORE CH=1", dlPDR)
	}
	if ulPDR.PDRID.Value != 300 || len(ulPDR.PDI.SDFFilter) == 0 ||
		!strings.Contains(ulPDR.PDI.SDFFilter[0].FlowDescription, "10.60.7.0/24") {
		t.Fatalf("anchor breakout PDR = %+v, want PDR 300 with the AF flow's SDF", ulPDR)
	}
	if len(anchorModFARs) != 1 {
		t.Fatalf("anchor modification Create FARs = %d, want 1 (breakout)", len(anchorModFARs))
	}
	bf := anchorModFARs[0]
	// The PSA fake allocates 0x1234 for its CH=1 N9 PDR (same
	// allocator as the N3 leg — the fake's fixed TEID).
	if bf.FARID.Value != 16 || bf.ForwardingParameters.OuterHeaderCreation == nil ||
		bf.ForwardingParameters.OuterHeaderCreation.TEID != 0x1234 {
		t.Fatalf("anchor breakout FAR = %+v, want FAR 16 OHC toward the PSA N9 TEID 0x1234", bf)
	}

	// Local PSA leg: one PSA2 session whose DL FAR targets the
	// anchor's modification-allocated N9 TEID 0xC001, on the
	// configured edge network instance.
	psaUPF.mu.Lock()
	psaPDRs := append([]pfcp.CreatePDR(nil), psaUPF.pdrs...)
	psaQERs := len(psaUPF.qers)
	psaUPF.mu.Unlock()
	if len(psaPDRs) != 2 {
		t.Fatalf("psa establishment PDRs = %d, want 2", len(psaPDRs))
	}
	if got := string(psaPDRs[0].PDI.NetworkInstance.Value); got != "edge-dn" {
		t.Fatalf("psa network instance = %q, want edge-dn", got)
	}
	if psaQERs != 0 {
		t.Fatalf("psa session carries %d QERs, want 0 (QoS stays on the anchor)", psaQERs)
	}

	// --- 4. AF session delete tears both legs down ------------------------
	delResp, err := http.Post(afBase+"/naf-session/v1/sessions/"+afSessionID+"/delete", "application/json", nil)
	if err != nil {
		t.Fatalf("POST af delete: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST af delete: status %d, want 204", delResp.StatusCode)
	}
	anchorUPF.mu.Lock()
	removedPDRs := append([]pfcp.RemovePDR(nil), anchorUPF.removedPDRs...)
	removedFARs := append([]pfcp.RemoveFAR(nil), anchorUPF.removedFARs...)
	anchorUPF.mu.Unlock()
	if len(removedPDRs) != 2 || removedPDRs[0].PDRID.Value != 300 || removedPDRs[1].PDRID.Value != 301 {
		t.Fatalf("anchor removed PDRs = %+v, want [300 301] (TS 29.244 §5.17.2)", removedPDRs)
	}
	if len(removedFARs) != 1 || removedFARs[0].FARID.Value != 16 {
		t.Fatalf("anchor removed FARs = %+v, want [16]", removedFARs)
	}
	psaUPF.mu.Lock()
	psaDeletions := psaUPF.deletions
	psaUPF.mu.Unlock()
	if psaDeletions != 1 {
		t.Fatalf("psa deletions = %d, want 1", psaDeletions)
	}
	// Still nothing toward the UE.
	select {
	case <-n1n2Ch:
		t.Fatal("ULCL removal triggered an N1N2 transfer; must be UE-invisible")
	case <-time.After(time.Second):
	}
}
