// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// app_qosmod_test.go — app-level dynamic-QoS N2 loop against a real
// PCF / UDSF / Postgres and the emulated UPF + AMF (the AMF/gNB NGAP
// legs have their own wire tests in nf/amf/internal/ngap):
//
//	establish (policy binds a static rule → QFI 2) → activate →
//	PCC-rule add via UpdateNotify → ONE N1N2 carrying the NAS
//	MODIFICATION COMMAND + the §9.3.4.3 Modify Request Transfer
//	(PDU_RES_MOD_REQ, add QFI 3 with GBR info) → gNB accepts
//	(PDU_RES_MOD_RSP) → rule removal → Modify with the QoS Flow to
//	Release List → rule re-add → gNB REFUSES QFI 3 → the SMF rolls
//	the flow back: Remove PDR/QER at the UPF + NAS-only delete
//	command toward the UE.
//
// TS 38.413 §8.2.3 (PDU Session Resource Modify), TS 24.501 §6.3.2
// (network-requested modification), TS 29.244 §7.5.4 (N4 legs).
package smf_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	ngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	namf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/nf/pcf"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf"
)

// afRuleDecision adds one AF-derived GBR rule (same shape the PCF's
// PolicyAuthorization leg produces — cf. the internal qosflow tests).
const afRuleDecision = `{"smPolicyDecision":{
  "pccRules":{"af-1-1-1":{
    "pccRuleId":"af-1-1-1","precedence":101,
    "flowInfos":[{"flowDescription":"permit out 17 from 192.168.10.5 to any 5004"}],
    "refQosData":["qd-af-1-1-1"]}},
  "qosDecs":{"qd-af-1-1-1":{
    "qosId":"qd-af-1-1-1","5qi":2,
    "maxbrUl":"20 Mbps","maxbrDl":"20 Mbps","gbrUl":"20 Mbps","gbrDl":"20 Mbps"}}}}`

const afRuleRemoval = `{"smPolicyDecision":{"pccRules":{"af-1-1-1":null},"qosDecs":{"qd-af-1-1-1":null}}}`

// postPolicyNotify acts as the PCF posting an SM Policy UpdateNotify
// (TS 29.512 §4.2.3.2) at the SMF's callback URI.
func postPolicyNotify(t *testing.T, base, ref, body string) {
	t.Helper()
	resp, err := http.Post(base+"/callbacks/sm-policy/"+ref+"/update",
		"application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatalf("POST sm-policy update: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(resp.Body)
		t.Fatalf("POST sm-policy update: status %d, want 204 (body: %s)", resp.StatusCode, raw.String())
	}
}

// postModifyOutcome acts as the AMF forwarding the gNB's Modify
// outcome (TS 38.413 §8.2.3.2 transparent transfer) to the SMF.
func postModifyOutcome(t *testing.T, base, ref, infoType string, transfer []byte) {
	t.Helper()
	updJSON, _ := json.Marshal(map[string]any{
		"n2SmInfo":     map[string]any{"contentId": "n2Info"},
		"n2SmInfoType": infoType,
	})
	ct, body, err := sbi.BuildRelated(updJSON, []sbi.BinaryPart{
		{ContentID: "n2Info", ContentType: sbi.ContentTypeNGAP, Body: transfer},
	})
	if err != nil {
		t.Fatalf("build modify multipart: %v", err)
	}
	resp, err := http.Post(base+"/nsmf-pdusession/v1/sm-contexts/"+ref+"/modify", ct, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST modify (%s): %v", infoType, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(resp.Body)
		t.Fatalf("POST modify (%s): status %d, want 200 (body: %s)", infoType, resp.StatusCode, raw.String())
	}
}

// waitN1N2 pops the next captured N1N2MessageTransfer.
func waitN1N2(t *testing.T, ch chan n1n2Capture, what string) n1n2Capture {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case <-time.After(15 * time.Second):
		t.Fatalf("no N1N2MessageTransfer within 15s (%s)", what)
		return n1n2Capture{}
	}
}

// modifyAddQFIs / modifyReleaseQFIs decode the QFI lists of a captured
// §9.3.4.3 Modify Request Transfer.
func modifyLists(t *testing.T, raw []byte) (adds map[uint8]*ngap.QosFlowLevelQosParameters, rels []uint8) {
	t.Helper()
	var rt ngap.PDUSessionResourceModifyRequestTransfer
	if err := rt.UnmarshalAPER(raw); err != nil {
		t.Fatalf("decode Modify Request Transfer: %v", err)
	}
	adds = map[uint8]*ngap.QosFlowLevelQosParameters{}
	for i := range rt.ProtocolIEs {
		ie := &rt.ProtocolIEs[i]
		if ie.Value.QosFlowAddOrModifyRequestList != nil {
			for _, item := range *ie.Value.QosFlowAddOrModifyRequestList {
				adds[uint8(item.QosFlowIdentifier)] = item.QosFlowLevelQosParameters
			}
		}
		if ie.Value.QosFlowListWithCause != nil {
			for _, item := range *ie.Value.QosFlowListWithCause {
				rels = append(rels, uint8(item.QosFlowIdentifier))
			}
		}
	}
	return adds, rels
}

func gnbModifyResponse(t *testing.T, accepted, failed []uint8) []byte {
	t.Helper()
	tr := ngap.PDUSessionResourceModifyResponseTransfer{}
	if len(accepted) > 0 {
		var list ngap.QosFlowAddOrModifyResponseList
		for _, q := range accepted {
			list = append(list, ngap.QosFlowAddOrModifyResponseItem{QosFlowIdentifier: ngap.QosFlowIdentifier(q)})
		}
		tr.QosFlowAddOrModifyResponseList = &list
	}
	if len(failed) > 0 {
		var list ngap.QosFlowListWithCause
		for _, q := range failed {
			cause := ngap.CauseRadioNetworkNotSupported5QIValue
			list = append(list, ngap.QosFlowWithCauseItem{
				QosFlowIdentifier: ngap.QosFlowIdentifier(q),
				Cause:             ngap.Cause{Present: ngap.CausePresentRadioNetwork, RadioNetwork: &cause},
			})
		}
		tr.QosFlowFailedToAddOrModifyList = &list
	}
	raw, err := tr.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal modify response transfer: %v", err)
	}
	return raw
}

func TestSMF_DynamicQoS_N2ModifyRoundTrip(t *testing.T) {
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

	// Reporting enabled: after each gNB Modify answer the SMF reports the
	// PCC-rule outcome to the real PCF (TS 29.512 §4.2.4). Best-effort —
	// the E2E below asserts the forward flow is unaffected regardless.
	smfApp, stop := startSMFCfg(t, dsn, udsfEP, "http://"+pcfApp.SBIAddr(), amfSrv.URL, upfAddr, true)
	defer stop()
	base := "http://" + smfApp.SBIAddr()

	// --- 1. Establish (writePolicy's static rule binds QFI 2) ------------
	const supi = "imsi-001010000000003"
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
		"smContextStatusUri": "http://amf.test/callbacks/sm-context-status/3",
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
	est := waitN1N2(t, n1n2Ch, "establishment")
	if len(est.N2) == 0 {
		t.Fatal("establishment must carry the N2 setup request")
	}

	// --- 2. PCC-rule add → NAS + N2 Modify in ONE transfer ---------------
	postPolicyNotify(t, base, ref, afRuleDecision)
	mod := waitN1N2(t, n1n2Ch, "rule-add modify")
	if len(mod.N1) == 0 || len(mod.N2) == 0 {
		t.Fatalf("modify transfer must carry NAS + N2 together (n1=%d, n2=%d)", len(mod.N1), len(mod.N2))
	}
	sm := mod.ReqData.N2InfoContainer.SmInfo
	if sm == nil || sm.N2InfoContent == nil || sm.N2InfoContent.NgapIeType == nil ||
		*sm.N2InfoContent.NgapIeType != namf.PDURESMODREQ {
		t.Fatalf("ngapIeType = %+v, want PDU_RES_MOD_REQ", sm)
	}
	adds, rels := modifyLists(t, mod.N2)
	// The static rule holds QFI 2; the AF rule binds the next free QFI 3.
	p, ok := adds[3]
	if !ok || len(adds) != 1 || len(rels) != 0 {
		t.Fatalf("modify lists = add %v / rel %v, want add QFI 3 only", adds, rels)
	}
	if p == nil || p.GBRQosInformation == nil ||
		uint64(p.GBRQosInformation.GuaranteedFlowBitRateUL) != 20_000_000 {
		t.Fatalf("QFI 3 QoS params = %+v, want GBR info with GFBR UL 20e6", p)
	}

	// --- 3. gNB accepts → flow settles ------------------------------------
	postModifyOutcome(t, base, ref, "PDU_RES_MOD_RSP", gnbModifyResponse(t, []uint8{3}, nil))
	upf.mu.Lock()
	nRemoved := len(upf.removedPDRs)
	upf.mu.Unlock()
	if nRemoved != 0 {
		t.Fatalf("accepted flow must not be rolled back (removedPDRs=%d)", nRemoved)
	}

	// --- 4. Rule removal → QoS Flow to Release List ----------------------
	postPolicyNotify(t, base, ref, afRuleRemoval)
	rem := waitN1N2(t, n1n2Ch, "rule-removal modify")
	adds, rels = modifyLists(t, rem.N2)
	if len(adds) != 0 || len(rels) != 1 || rels[0] != 3 {
		t.Fatalf("removal lists = add %v / rel %v, want release QFI 3 only", adds, rels)
	}
	upf.mu.Lock()
	nRemoved = len(upf.removedPDRs)
	upf.mu.Unlock()
	if nRemoved != 2 { // UL PDR 106 + DL PDR 107 of QFI 3
		t.Fatalf("removal must remove the flow's PDR pair (removedPDRs=%d, want 2)", nRemoved)
	}

	// --- 5. Rule re-add, gNB REFUSES → rollback ---------------------------
	postPolicyNotify(t, base, ref, afRuleDecision)
	readd := waitN1N2(t, n1n2Ch, "rule re-add modify")
	adds, _ = modifyLists(t, readd.N2)
	if _, ok := adds[3]; !ok {
		t.Fatalf("re-add lists = %v, want QFI 3 again", adds)
	}
	postModifyOutcome(t, base, ref, "PDU_RES_MOD_RSP", gnbModifyResponse(t, nil, []uint8{3}))

	// N4 rollback: the QFI-3 PDR pair removed again (4 removals total).
	upf.mu.Lock()
	nRemoved = len(upf.removedPDRs)
	upf.mu.Unlock()
	if nRemoved != 4 {
		t.Fatalf("failed flow must be rolled back at the UPF (removedPDRs=%d, want 4)", nRemoved)
	}
	// NAS rollback: a NAS-only delete command replaces the pending one.
	rb := waitN1N2(t, n1n2Ch, "rollback command")
	if len(rb.N1) == 0 || len(rb.N2) != 0 {
		t.Fatalf("rollback must be NAS-only (n1=%d, n2=%d)", len(rb.N1), len(rb.N2))
	}

	// --- 6. Release cleanly ------------------------------------------------
	relResp, err := http.Post(base+"/nsmf-pdusession/v1/sm-contexts/"+ref+"/release", "application/json", nil)
	if err != nil {
		t.Fatalf("POST release: %v", err)
	}
	_ = relResp.Body.Close()
	if relResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST release: status %d, want 204", relResp.StatusCode)
	}
}
