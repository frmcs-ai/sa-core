// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// app_cm_test.go — app-level connection-management loop against a
// real PCF / UDSF / Postgres and the emulated UPF + AMF:
//
//	establish → activate → AN Release (upCnxState=DEACTIVATED, UPF
//	FAR → BUFF+NOCP) → downlink data (UPF §7.5.8.2 Downlink Data
//	Report) → SMF answers the report AND fires the paging trigger
//	(Namf N1N2 with PDU_RES_SETUP_REQ) → re-activation
//	(upCnxState=ACTIVATING → fresh Setup Response → ACTIVATED) →
//	a stale report after re-activation is acknowledged as a no-op.
//
// TS 23.502 §4.2.6 (AN Release) + §4.2.3.3 (network-triggered Service
// Request); the AMF-side paging on the N1N2 trigger is proven by the
// AMF's own scenario-18 tests.
package smf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	asnrt "github.com/makemytechnology/asn1go/pkg/runtime"
	ngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	namf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmf_pdusession"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
)

func postUpCnxState(t *testing.T, base, ref, state string) gen.SmContextUpdatedData {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"upCnxState": state})
	resp, err := http.Post(base+"/nsmf-pdusession/v1/sm-contexts/"+ref+"/modify",
		"application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST modify (%s): %v", state, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(resp.Body)
		t.Fatalf("POST modify (%s): status %d, want 200 (body: %s)", state, resp.StatusCode, raw.String())
	}
	var out gen.SmContextUpdatedData
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode updated: %v", err)
	}
	return out
}

func TestSMF_ANRelease_DownlinkData_PagingTrigger(t *testing.T) {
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

	upf, upfAddr := startFakeUPF(t)
	amfSrv, n1n2Ch := startFakeAMF(t)

	smfApp, stop := startSMF(t, dsn, udsfEP, "http://"+pcfApp.SBIAddr(), amfSrv.URL, upfAddr)
	defer stop()
	base := "http://" + smfApp.SBIAddr()

	// --- 1. Establish + activate (condensed happy path) -----------------
	const supi = "imsi-001010000000002"
	const psi = 5
	ref := supi + "-5"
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
		"smContextStatusUri": "http://amf.test/callbacks/sm-context-status/2",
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
	select {
	case <-n1n2Ch: // establishment N1/N2 — drained, asserted elsewhere
	case <-time.After(15 * time.Second):
		t.Fatal("no establishment N1N2MessageTransfer within 15s")
	}

	gnbTransfer := &ngap.PDUSessionResourceSetupResponseTransfer{
		DLQosFlowPerTNLInformation: ngap.QosFlowPerTNLInformation{
			UPTransportLayerInformation: ngap.UPTransportLayerInformation{
				Present: ngap.UPTransportLayerInformationPresentGTPTunnel,
				GTPTunnel: &ngap.GTPTunnel{
					TransportLayerAddress: ngap.TransportLayerAddress(asnrt.BitString{Bytes: []byte{192, 168, 1, 1}, BitLength: 32}),
					GTPTEID:               ngap.GTPTEID{0, 0, 0x56, 0x78},
				},
			},
			AssociatedQosFlowList: ngap.AssociatedQosFlowList{{QosFlowIdentifier: 1}},
		},
	}
	n2rsp, err := gnbTransfer.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal setup response transfer: %v", err)
	}
	postSetupRsp := func() gen.SmContextUpdatedData {
		updJSON, _ := json.Marshal(map[string]any{
			"n2SmInfo":     map[string]any{"contentId": "n2Rsp"},
			"n2SmInfoType": "PDU_RES_SETUP_RSP",
		})
		uct, ubody, err := sbi.BuildRelated(updJSON, []sbi.BinaryPart{
			{ContentID: "n2Rsp", ContentType: sbi.ContentTypeNGAP, Body: n2rsp},
		})
		if err != nil {
			t.Fatalf("build modify multipart: %v", err)
		}
		modResp, err := http.Post(base+"/nsmf-pdusession/v1/sm-contexts/"+ref+"/modify", uct, bytes.NewReader(ubody))
		if err != nil {
			t.Fatalf("POST modify (setup rsp): %v", err)
		}
		defer modResp.Body.Close()
		if modResp.StatusCode != http.StatusOK {
			raw := new(bytes.Buffer)
			_, _ = raw.ReadFrom(modResp.Body)
			t.Fatalf("POST modify (setup rsp): status %d, want 200 (body: %s)", modResp.StatusCode, raw.String())
		}
		var updated gen.SmContextUpdatedData
		_ = json.NewDecoder(modResp.Body).Decode(&updated)
		return updated
	}
	if updated := postSetupRsp(); updated.UpCnxState == nil || *updated.UpCnxState != gen.ACTIVATED {
		t.Fatalf("upCnxState after activation = %v, want ACTIVATED", updated.UpCnxState)
	}

	// --- 2. AN Release: deactivate the user plane ------------------------
	if out := postUpCnxState(t, base, ref, "DEACTIVATED"); out.UpCnxState == nil || *out.UpCnxState != gen.DEACTIVATED {
		t.Fatalf("upCnxState = %v, want DEACTIVATED", out.UpCnxState)
	}
	upf.mu.Lock()
	nDeact := len(upf.deactivations)
	var deact pfcp.ApplyAction
	if nDeact > 0 {
		deact = upf.deactivations[0]
	}
	upf.mu.Unlock()
	if nDeact != 1 {
		t.Fatalf("UPF deactivations = %d, want 1", nDeact)
	}
	if deact.BUFF != 1 || deact.NOCP != 1 {
		t.Fatalf("deactivation Apply Action = %+v, want BUFF=1 NOCP=1 (TS 29.244 §8.2.26)", deact)
	}

	// --- 3. Downlink data → DDN → paging trigger -------------------------
	upf.sendDLDR(t, 100)
	select {
	case rr := <-upf.reportResps:
		if rr.Cause.Value != pfcp.CauseRequestAccepted {
			t.Fatalf("Session Report Response cause = %d, want accepted", rr.Cause.Value)
		}
		if rr.SequenceNumber != 100 {
			t.Fatalf("Session Report Response seq = %d, want 100", rr.SequenceNumber)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("UPF never received the Session Report Response")
	}
	select {
	case trig := <-n1n2Ch:
		if len(trig.N2) == 0 {
			t.Fatal("paging trigger must carry the N2 setup request")
		}
		sm := trig.ReqData.N2InfoContainer.SmInfo
		if sm == nil || sm.N2InfoContent == nil || sm.N2InfoContent.NgapIeType == nil ||
			*sm.N2InfoContent.NgapIeType != namf.PDURESSETUPREQ {
			t.Fatalf("paging trigger ngapIeType = %+v, want PDU_RES_SETUP_REQ", sm)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no N1N2 paging trigger within 10s of the Downlink Data Report")
	}

	// --- 4. UE returns: re-activation completes --------------------------
	if out := postUpCnxState(t, base, ref, "ACTIVATING"); out.UpCnxState == nil || *out.UpCnxState != gen.ACTIVATING {
		t.Fatalf("upCnxState = %v, want ACTIVATING", out.UpCnxState)
	}
	select {
	case reAct := <-n1n2Ch: // the re-pushed setup request
		if len(reAct.N2) == 0 {
			t.Fatal("re-activation push must carry the N2 setup request")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no re-activation N1N2 push within 10s")
	}
	if updated := postSetupRsp(); updated.UpCnxState == nil || *updated.UpCnxState != gen.ACTIVATED {
		t.Fatalf("upCnxState after re-activation = %v, want ACTIVATED", updated.UpCnxState)
	}

	// --- 5. Stale report after re-activation → acked no-op ---------------
	upf.sendDLDR(t, 101)
	select {
	case rr := <-upf.reportResps:
		if rr.Cause.Value != pfcp.CauseRequestAccepted {
			t.Fatalf("stale report cause = %d, want accepted", rr.Cause.Value)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no Session Report Response for the stale report")
	}
	select {
	case <-n1n2Ch:
		t.Fatal("stale report must not fire another paging trigger")
	case <-time.After(500 * time.Millisecond):
	}
}
