// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// n2modify_test.go — the N2 leg of dynamic QoS (TS 38.413 §8.2.3):
// wire pin of the PDU Session Resource Modify Request Transfer
// (§9.3.4.3), NAS + N2 riding one N1N2 transfer, the T3591
// retransmission carrying the paired N2, and the folding of the gNB's
// Modify Response (§9.3.4.4) / Unsuccessful Transfer (§9.3.4.17) into
// the persisted flow state incl. the failed-flow rollback.
package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	ngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	namf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	npcf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/npcf_smpolicycontrol"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/n4"
)

// errPCFDown makes the fake PCF fail the reverse rule-outcome report.
var errPCFDown = errors.New("pcf unreachable")

// videoFlow is the persisted QoSFlow the videoRuleDecision binds
// (QFI 2, 5QI 2, GBR 20 Mbps) — see qosflow_test.go.
var videoFlow = QoSFlow{
	PCCRuleID: "af-1-1-1", QFI: 2, FiveQI: 2, Precedence: 101,
	FlowDescs: []string{testDLDesc, testULDesc},
	MbrUL:     "20 Mbps", MbrDL: "20 Mbps", GbrUL: "20 Mbps", GbrDL: "20 Mbps",
	ULPDRID: 104, DLPDRID: 105, QERID: 2,
}

// wantModifyTransferHex pins the APER encoding of the §9.3.4.3 Modify
// Request Transfer for: session AMBR 200 Mbps UL / 1 Gbps DL, one add
// item (QFI 2, non-dynamic 5QI 2, ARP 8 shall-not-trigger /
// not-preemptable, GBR info GFBR=MFBR=20 Mbps both directions) and
// one release item (QFI 3, cause nas/normal-release):
//
//	000003                  3 protocol IEs
//	0082 00 0a ...          id 130 PDUSessionAggregateMaximumBitRate (reject)
//	     0c3b9aca00         DL 1e9 bps
//	     300bebc200         UL 2e8 bps
//	0087 00 1b ...          id 135 QosFlowAddOrModifyRequestList (reject)
//	     QFI 2, nonDynamic5QI 2, ARP 8, GBR 4 × 20e6 bps
//	0089 00 03 000680       id 137 QosFlowToReleaseList (reject)
//	     QFI 3, cause nas(0) = normal-release
const wantModifyTransferHex = "0000030082000a0c3b9aca00300bebc2000087001b01012000021c006001312d003001312d003001312d003001312d0000890003000680"

func TestModifyRequestTransfer_WirePin(t *testing.T) {
	rel3 := videoFlow
	rel3.QFI = 3
	got, err := buildModifyRequestTransfer(
		bpsFromBitRate("200 Mbps"), bpsFromBitRate("1 Gbps"),
		[]QoSFlow{videoFlow}, []QoSFlow{rel3}, 8)
	if err != nil {
		t.Fatalf("buildModifyRequestTransfer: %v", err)
	}
	want, _ := hex.DecodeString(wantModifyTransferHex)
	if !bytes.Equal(got, want) {
		t.Fatalf("Modify Request Transfer (TS 38.413 §9.3.4.3):\n got %x\nwant %x", got, want)
	}

	// Decode round-trip: the add item carries the GBR info, the
	// release item the nas/normal-release cause.
	var rt ngap.PDUSessionResourceModifyRequestTransfer
	if err := rt.UnmarshalAPER(got); err != nil {
		t.Fatalf("decode round-trip: %v", err)
	}
	var adds *ngap.QosFlowAddOrModifyRequestList
	var rels *ngap.QosFlowListWithCause
	for i := range rt.ProtocolIEs {
		ie := &rt.ProtocolIEs[i]
		if ie.Value.QosFlowAddOrModifyRequestList != nil {
			adds = ie.Value.QosFlowAddOrModifyRequestList
		}
		if ie.Value.QosFlowListWithCause != nil {
			rels = ie.Value.QosFlowListWithCause
		}
	}
	if adds == nil || len(*adds) != 1 {
		t.Fatalf("add list = %v, want 1 item", adds)
	}
	add := (*adds)[0]
	if int(add.QosFlowIdentifier) != 2 {
		t.Fatalf("add QFI = %d, want 2", add.QosFlowIdentifier)
	}
	p := add.QosFlowLevelQosParameters
	if p == nil || p.QosCharacteristics.NonDynamic5QI == nil || int(p.QosCharacteristics.NonDynamic5QI.FiveQI) != 2 {
		t.Fatalf("QoS characteristics = %+v, want non-dynamic 5QI 2", p)
	}
	if p.GBRQosInformation == nil || uint64(p.GBRQosInformation.GuaranteedFlowBitRateUL) != 20_000_000 {
		t.Fatalf("GBR info = %+v, want GFBR UL 20e6 bps", p.GBRQosInformation)
	}
	if rels == nil || len(*rels) != 1 || int((*rels)[0].QosFlowIdentifier) != 3 {
		t.Fatalf("release list = %v, want QFI 3", rels)
	}
	if (*rels)[0].Cause.Nas == nil || *(*rels)[0].Cause.Nas != ngap.CauseNasNormalRelease {
		t.Fatalf("release cause = %+v, want nas/normal-release", (*rels)[0].Cause)
	}
}

// TestSmPolicyUpdateNotify_SendsN2ModifyWithNAS — the flow-creating
// UpdateNotify sends the NAS MODIFICATION COMMAND and the §9.3.4.3
// Modify Request Transfer in the SAME N1N2 transfer (n2InfoContent
// PDU_RES_MOD_REQ), and persists both + the pending QFIs for the
// Modify Response correlation.
func TestSmPolicyUpdateNotify_SendsN2ModifyWithNAS(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) { c.QERID = n4.SessionQERID })

	if w := r.postNotify(t, videoRuleDecision); w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body: %s)", w.Code, w.Body.String())
	}

	if len(r.amf.n1s) != 1 || len(r.amf.n2s) != 1 {
		t.Fatalf("transfers = %d n1 / %d n2, want 1 call carrying both", len(r.amf.n1s), len(r.amf.n2s))
	}
	if r.amf.n1s[0][3] != nas.MessageTypePDUSessionModificationCommand {
		t.Fatalf("N1 message type %#x, want MODIFICATION COMMAND", r.amf.n1s[0][3])
	}
	if r.amf.n2Types[0] != namf.PDURESMODREQ {
		t.Fatalf("ngapIeType = %q, want PDU_RES_MOD_REQ", r.amf.n2Types[0])
	}
	var rt ngap.PDUSessionResourceModifyRequestTransfer
	if err := rt.UnmarshalAPER(r.amf.n2s[0]); err != nil {
		t.Fatalf("N2 blob is not a Modify Request Transfer: %v", err)
	}
	var adds *ngap.QosFlowAddOrModifyRequestList
	for i := range rt.ProtocolIEs {
		if rt.ProtocolIEs[i].Value.QosFlowAddOrModifyRequestList != nil {
			adds = rt.ProtocolIEs[i].Value.QosFlowAddOrModifyRequestList
		}
	}
	if adds == nil || len(*adds) != 1 || int((*adds)[0].QosFlowIdentifier) != 2 {
		t.Fatalf("add list = %v, want the new QFI 2", adds)
	}

	smCtx := r.loadCtx(t)
	if !bytes.Equal(smCtx.PendingN2, r.amf.n2s[0]) {
		t.Fatalf("PendingN2 not persisted as sent")
	}
	if len(smCtx.PendingModQFIs) != 1 || smCtx.PendingModQFIs[0] != 2 {
		t.Fatalf("PendingModQFIs = %v, want [2]", smCtx.PendingModQFIs)
	}
}

// TestSmPolicyUpdateNotify_AmbrOnly_NoN2 — the legacy AMBR-only
// decision stays NAS-only: no N2 blob, no ngapIeType, no pending
// correlation state (legacy path byte-identity is pinned separately
// in TestSmPolicyUpdateNotify_NoRules_LegacyBytesUnchanged).
func TestSmPolicyUpdateNotify_AmbrOnly_NoN2(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) { c.QERID = n4.SessionQERID })

	body := `{"smPolicyDecision":{"sessRules":{"rule-1":{"sessRuleId":"rule-1","authSessAmbr":{"uplink":"50 Mbps","downlink":"80 Mbps"}}}}}`
	if w := r.postNotify(t, body); w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", w.Code)
	}
	if len(r.amf.n2s) != 1 || len(r.amf.n2s[0]) != 0 || r.amf.n2Types[0] != "" {
		t.Fatalf("AMBR-only notify must not carry N2 (n2=%d bytes, type=%q)",
			len(r.amf.n2s[0]), r.amf.n2Types[0])
	}
	smCtx := r.loadCtx(t)
	if len(smCtx.PendingN2) != 0 || len(smCtx.PendingModQFIs) != 0 {
		t.Fatalf("AMBR-only notify must not persist N2 correlation state")
	}
}

// TestSmPolicyUpdateNotify_ReplacedRule_AddOnlyOnN2 — a rule changed
// in place is released + re-created under the SAME QFI at NAS/N4
// level, but on N2 it must ride the add-or-modify list ONLY: the gNB
// overwrites the item for an existing QFI (TS 38.413 §8.2.3.2) and
// the same QFI in both lists is a per-flow failure (§8.2.3.4).
func TestSmPolicyUpdateNotify_ReplacedRule_AddOnlyOnN2(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) {
		c.QERID = n4.SessionQERID
		old := videoFlow
		old.Precedence = 55 // differs from the decision's 101 → replace
		c.Flows = []QoSFlow{old}
	})

	if w := r.postNotify(t, videoRuleDecision); w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body: %s)", w.Code, w.Body.String())
	}
	var rt ngap.PDUSessionResourceModifyRequestTransfer
	if err := rt.UnmarshalAPER(r.amf.n2s[0]); err != nil {
		t.Fatalf("decode N2: %v", err)
	}
	for i := range rt.ProtocolIEs {
		ie := &rt.ProtocolIEs[i]
		if ie.Value.QosFlowListWithCause != nil {
			t.Fatalf("replaced rule must not appear in the QoS Flow to Release List (TS 38.413 §8.2.3.4)")
		}
		if l := ie.Value.QosFlowAddOrModifyRequestList; l != nil {
			if len(*l) != 1 || int((*l)[0].QosFlowIdentifier) != 2 {
				t.Fatalf("add list = %v, want the replaced QFI 2 only", l)
			}
		}
	}
}

// TestSmPolicyUpdateNotify_RuleRemoval_ReleaseListOnN2 — a NULL map
// entry (TS 29.512 §4.2.6.2.2) produces a release-only transfer.
func TestSmPolicyUpdateNotify_RuleRemoval_ReleaseListOnN2(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) {
		c.QERID = n4.SessionQERID
		c.Flows = []QoSFlow{videoFlow}
	})

	body := `{"smPolicyDecision":{"pccRules":{"af-1-1-1":null},"qosDecs":{"qd-af-1-1-1":null}}}`
	if w := r.postNotify(t, body); w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body: %s)", w.Code, w.Body.String())
	}
	if r.amf.n2Types[0] != namf.PDURESMODREQ {
		t.Fatalf("ngapIeType = %q, want PDU_RES_MOD_REQ", r.amf.n2Types[0])
	}
	var rt ngap.PDUSessionResourceModifyRequestTransfer
	if err := rt.UnmarshalAPER(r.amf.n2s[0]); err != nil {
		t.Fatalf("decode N2: %v", err)
	}
	var rels *ngap.QosFlowListWithCause
	for i := range rt.ProtocolIEs {
		if rt.ProtocolIEs[i].Value.QosFlowAddOrModifyRequestList != nil {
			t.Fatalf("removal must not carry an add-or-modify list")
		}
		if rt.ProtocolIEs[i].Value.QosFlowListWithCause != nil {
			rels = rt.ProtocolIEs[i].Value.QosFlowListWithCause
		}
	}
	if rels == nil || len(*rels) != 1 || int((*rels)[0].QosFlowIdentifier) != 2 {
		t.Fatalf("release list = %v, want QFI 2", rels)
	}
	// Release-only change: nothing awaits gNB add confirmation.
	if got := r.loadCtx(t).PendingModQFIs; len(got) != 0 {
		t.Fatalf("PendingModQFIs = %v, want none for a release-only change", got)
	}
}

// --- T3591 retransmission carries the paired N2 ------------------------------

func TestT3591Retransmit_CarriesPendingN2(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) { c.QERID = n4.SessionQERID })
	if w := r.postNotify(t, videoRuleDecision); w.Code != http.StatusNoContent {
		t.Fatalf("notify: %d", w.Code)
	}

	r.fire(EventT3591Expired)
	if len(r.amf.n2s) != 2 {
		t.Fatalf("transfers = %d, want 2 (initial + retransmission)", len(r.amf.n2s))
	}
	if !bytes.Equal(r.amf.n2s[1], r.amf.n2s[0]) || r.amf.n2Types[1] != namf.PDURESMODREQ {
		t.Fatalf("retransmission must carry the identical pending N2 (PDU_RES_MOD_REQ)")
	}
	if !bytes.Equal(r.amf.n1s[1], r.amf.n1s[0]) {
		t.Fatalf("retransmission must carry the identical pending N1")
	}
}

// --- Modify Response folding ---------------------------------------------------

// buildModifyResponseTransfer mirrors the gNB encoding a §9.3.4.4
// Response Transfer with accepted / failed QFI lists.
func buildModifyResponseTransfer(t *testing.T, accepted, failed []uint8) []byte {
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

// buildModifyUnsuccessfulTransfer mirrors the gNB encoding a §9.3.4.17
// Unsuccessful Transfer.
func buildModifyUnsuccessfulTransfer(t *testing.T) []byte {
	t.Helper()
	cause := ngap.CauseRadioNetworkRadioResourcesNotAvailable
	tr := ngap.PDUSessionResourceModifyUnsuccessfulTransfer{
		Cause: ngap.Cause{Present: ngap.CausePresentRadioNetwork, RadioNetwork: &cause},
	}
	raw, err := tr.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal modify unsuccessful transfer: %v", err)
	}
	return raw
}

// postN2 drives UpdateSmContext with an N2 SM information blob of the
// given n2SmInfoType — the AMF's forwarding shape.
func (r *rig) postN2(t *testing.T, infoType string, raw []byte) *httptest.ResponseRecorder {
	t.Helper()
	updJSON, _ := json.Marshal(map[string]any{
		"n2SmInfo":     map[string]any{"contentId": "n2Info"},
		"n2SmInfoType": infoType,
	})
	ct, body, err := sbi.BuildRelated(updJSON, []sbi.BinaryPart{
		{ContentID: "n2Info", ContentType: sbi.ContentTypeNGAP, Body: raw},
	})
	if err != nil {
		t.Fatalf("build multipart: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost,
		"/sm-contexts/"+testRef+"/modify", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	w := httptest.NewRecorder()
	Router(r.h).ServeHTTP(w, req)
	return w
}

// seedPendingModify puts the session into the post-notify state: flow
// bound, MODIFY pending under T3591, N2 sent, QFI 2 awaiting the gNB.
func (r *rig) seedPendingModify(t *testing.T) {
	t.Helper()
	r.seed(t, func(c *SMContext) {
		c.QERID = n4.SessionQERID
		c.Flows = []QoSFlow{videoFlow}
		c.PendingProc = pendingModify
		c.PendingN1 = []byte{0x2E, testPSI, 0, nas.MessageTypePDUSessionModificationCommand}
		c.PendingN2 = []byte{0xde, 0xad}
		c.PendingModQFIs = []uint8{2}
	})
}

func TestN2ModifyResponse_FoldsAcceptance(t *testing.T) {
	r := newRig(t)
	r.seedPendingModify(t)

	w := r.postN2(t, "PDU_RES_MOD_RSP", buildModifyResponseTransfer(t, []uint8{2}, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}

	smCtx := r.loadCtx(t)
	if len(smCtx.PendingN2) != 0 || len(smCtx.PendingModQFIs) != 0 {
		t.Fatalf("accepted response must clear the N2 correlation state (n2=%d qfis=%v)",
			len(smCtx.PendingN2), smCtx.PendingModQFIs)
	}
	if len(smCtx.Flows) != 1 || smCtx.Flows[0].QFI != 2 {
		t.Fatalf("flows after acceptance = %v, want QFI 2 kept", smCtx.Flows)
	}
	// The NAS side is still under T3591 (the COMPLETE closes it).
	if smCtx.PendingProc != pendingModify || len(smCtx.PendingN1) == 0 {
		t.Fatalf("NAS supervision must survive the N2 answer")
	}
	if len(r.n4c.flowReleases) != 0 || len(r.amf.n1s) != 0 {
		t.Fatalf("acceptance must not touch N4 or send NAS")
	}
}

func TestN2ModifyResponse_FailedFlowRollback(t *testing.T) {
	r := newRig(t)
	r.seedPendingModify(t)

	w := r.postN2(t, "PDU_RES_MOD_RSP", buildModifyResponseTransfer(t, nil, []uint8{2}))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}

	// N4: the failed flow's PDR/QER pair is removed.
	if len(r.n4c.flowReleases) != 1 || len(r.n4c.flowReleases[0]) != 1 {
		t.Fatalf("N4 flow releases = %v, want one batch with one flow", r.n4c.flowReleases)
	}
	rel := r.n4c.flowReleases[0][0]
	if rel.ULPDRID != 104 || rel.DLPDRID != 105 || rel.QERID != 2 {
		t.Fatalf("released N4 IDs = (%d,%d,%d), want (104,105,2)", rel.ULPDRID, rel.DLPDRID, rel.QERID)
	}

	smCtx := r.loadCtx(t)
	if len(smCtx.Flows) != 0 {
		t.Fatalf("failed flow must leave the persisted flow map, got %v", smCtx.Flows)
	}
	if len(smCtx.PendingN2) != 0 || len(smCtx.PendingModQFIs) != 0 {
		t.Fatalf("N2 correlation state must be cleared")
	}

	// NAS: a delete command for QRI 2 replaces the pending command
	// under T3591 (the UE holds a rule without a radio leg).
	if len(r.amf.n1s) != 1 {
		t.Fatalf("N1 sends = %d, want the rollback MODIFICATION COMMAND", len(r.amf.n1s))
	}
	n1 := r.amf.n1s[0]
	if n1[3] != nas.MessageTypePDUSessionModificationCommand {
		t.Fatalf("rollback message type %#x, want MODIFICATION COMMAND", n1[3])
	}
	if got := tlveValue(t, n1[4:], 122); !bytes.Equal(got, []byte{2, 0, 1, 0b010 << 5}) {
		t.Fatalf("rollback QoS rules IE = %x, want delete of QRI 2", got)
	}
	if !bytes.Equal(smCtx.PendingN1, n1) || smCtx.PendingProc != pendingModify || smCtx.N1Retransmits != 0 {
		t.Fatalf("rollback command must become the pending N1 under T3591")
	}
	arm := lastArm(t, r.sched)
	if arm.op.ID != TimerT3591 {
		t.Fatalf("armed %q, want T3591", arm.op.ID)
	}
	if len(r.amf.n2s[0]) != 0 || r.amf.n2Types[0] != "" {
		t.Fatalf("rollback is NAS-only — the gNB already refused the flow")
	}
}

// TestN2ModifyResponse_StaleFailedQFI_NoRollback — a failed QFI the
// SMF never asked about (stale / duplicated answer) must not tear
// down an installed flow (stale-fire no-op posture).
func TestN2ModifyResponse_StaleFailedQFI_NoRollback(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) {
		c.QERID = n4.SessionQERID
		c.Flows = []QoSFlow{videoFlow} // installed, NOT pending
	})

	w := r.postN2(t, "PDU_RES_MOD_RSP", buildModifyResponseTransfer(t, nil, []uint8{2}))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if len(r.n4c.flowReleases) != 0 || len(r.amf.n1s) != 0 {
		t.Fatalf("stale failed QFI must be a no-op")
	}
	if got := r.loadCtx(t).Flows; len(got) != 1 {
		t.Fatalf("flows = %v, want the installed flow kept", got)
	}
}

// --- reverse PCC-rule outcome report (TS 29.512 §4.2.4) ---------------------

// TestN2ModifyResponse_ReportsActiveToPCF — the gNB admits the pending
// QoS flow (QFI 2, AF rule af-1-1-1); with reporting enabled the SMF
// posts an Npcf_SMPolicyControl_Update carrying ruleReports{af-1-1-1,
// ACTIVE} keyed by smPolicyId.
func TestN2ModifyResponse_ReportsActiveToPCF(t *testing.T) {
	r := newRig(t)
	r.enableRuleReports()
	r.seedPendingModify(t)

	if w := r.postN2(t, "PDU_RES_MOD_RSP", buildModifyResponseTransfer(t, []uint8{2}, nil)); w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if len(r.pcf.updates) != 1 {
		t.Fatalf("PCF updates = %d, want 1 rule report", len(r.pcf.updates))
	}
	u := r.pcf.updates[0]
	if u.smPolicyID != "pol-1" {
		t.Fatalf("report smPolicyId = %q, want pol-1", u.smPolicyID)
	}
	if u.upd.RuleReports == nil || len(*u.upd.RuleReports) != 1 {
		t.Fatalf("ruleReports = %v, want one report", u.upd.RuleReports)
	}
	rep := (*u.upd.RuleReports)[0]
	if rep.RuleStatus != npcf.ACTIVE {
		t.Fatalf("ruleStatus = %q, want ACTIVE", rep.RuleStatus)
	}
	if len(rep.PccRuleIds) != 1 || rep.PccRuleIds[0] != "af-1-1-1" {
		t.Fatalf("pccRuleIds = %v, want [af-1-1-1] (QFI 2 ↔ rule)", rep.PccRuleIds)
	}
	if rep.FailureCode != nil {
		t.Fatalf("ACTIVE report must carry no failureCode, got %v", *rep.FailureCode)
	}
}

// TestN2ModifyResponse_ReportsInactiveOnFailure — the gNB refuses the
// pending QFI 2: the SMF rolls the flow back AND reports af-1-1-1
// INACTIVE + RES_ALLO_FAIL. The rule↔QFI binding must resolve from the
// pre-rollback flow set.
func TestN2ModifyResponse_ReportsInactiveOnFailure(t *testing.T) {
	r := newRig(t)
	r.enableRuleReports()
	r.seedPendingModify(t)

	if w := r.postN2(t, "PDU_RES_MOD_RSP", buildModifyResponseTransfer(t, nil, []uint8{2})); w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if len(r.pcf.updates) != 1 {
		t.Fatalf("PCF updates = %d, want 1 rule report", len(r.pcf.updates))
	}
	reps := r.pcf.updates[0].upd.RuleReports
	if reps == nil || len(*reps) != 1 {
		t.Fatalf("ruleReports = %v, want one report", reps)
	}
	rep := (*reps)[0]
	if rep.RuleStatus != npcf.INACTIVE {
		t.Fatalf("ruleStatus = %q, want INACTIVE", rep.RuleStatus)
	}
	if len(rep.PccRuleIds) != 1 || rep.PccRuleIds[0] != "af-1-1-1" {
		t.Fatalf("pccRuleIds = %v, want [af-1-1-1]", rep.PccRuleIds)
	}
	if rep.FailureCode == nil || *rep.FailureCode != npcf.RESALLOFAIL {
		t.Fatalf("failureCode = %v, want RES_ALLO_FAIL", rep.FailureCode)
	}
}

// TestN2ModifyFailure_ReportsInactiveToPCF — a whole-session reject
// reports every asked-about AF flow INACTIVE + RES_ALLO_FAIL.
func TestN2ModifyFailure_ReportsInactiveToPCF(t *testing.T) {
	r := newRig(t)
	r.enableRuleReports()
	r.seedPendingModify(t)

	if w := r.postN2(t, "PDU_RES_MOD_FAIL", buildModifyUnsuccessfulTransfer(t)); w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if len(r.pcf.updates) != 1 {
		t.Fatalf("PCF updates = %d, want 1 rule report", len(r.pcf.updates))
	}
	reps := r.pcf.updates[0].upd.RuleReports
	if reps == nil || len(*reps) != 1 || (*reps)[0].RuleStatus != npcf.INACTIVE {
		t.Fatalf("ruleReports = %v, want one INACTIVE report", reps)
	}
	if fc := (*reps)[0].FailureCode; fc == nil || *fc != npcf.RESALLOFAIL {
		t.Fatalf("failureCode = %v, want RES_ALLO_FAIL", fc)
	}
}

// TestN2ModifyResponse_PCFDown_SessionUnaffected — a PCF that fails the
// report must not break the session: the flow folding still succeeds
// (200, flow kept) and only a warning is logged (best-effort).
func TestN2ModifyResponse_PCFDown_SessionUnaffected(t *testing.T) {
	r := newRig(t)
	r.enableRuleReports()
	r.pcf.err = errPCFDown
	r.seedPendingModify(t)

	if w := r.postN2(t, "PDU_RES_MOD_RSP", buildModifyResponseTransfer(t, []uint8{2}, nil)); w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 despite PCF-down report", w.Code)
	}
	if len(r.pcf.updates) != 1 {
		t.Fatalf("SMF must still attempt the report (best-effort), updates = %d", len(r.pcf.updates))
	}
	smCtx := r.loadCtx(t)
	if len(smCtx.Flows) != 1 || smCtx.Flows[0].QFI != 2 {
		t.Fatalf("flows after acceptance = %v, want QFI 2 kept — a failed report must not touch state", smCtx.Flows)
	}
}

// TestN2ModifyResponse_ReportingDisabled_NoPCFUpdate — with reporting
// off (the default) the accept fold sends no report: legacy byte-
// identical fire-and-forget.
func TestN2ModifyResponse_ReportingDisabled_NoPCFUpdate(t *testing.T) {
	r := newRig(t) // reporting NOT enabled
	r.seedPendingModify(t)

	if w := r.postN2(t, "PDU_RES_MOD_RSP", buildModifyResponseTransfer(t, []uint8{2}, nil)); w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if len(r.pcf.updates) != 0 {
		t.Fatalf("reporting disabled must send no PCF update, got %d", len(r.pcf.updates))
	}
}

func TestN2ModifyFailure_AbortsProcedure(t *testing.T) {
	r := newRig(t)
	r.seedPendingModify(t)

	w := r.postN2(t, "PDU_RES_MOD_FAIL", buildModifyUnsuccessfulTransfer(t))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}

	// All pending adds rolled back at N4 + flow map level.
	if len(r.n4c.flowReleases) != 1 || len(r.n4c.flowReleases[0]) != 1 {
		t.Fatalf("N4 flow releases = %v, want the pending add rolled back", r.n4c.flowReleases)
	}
	smCtx := r.loadCtx(t)
	if len(smCtx.Flows) != 0 {
		t.Fatalf("flows = %v, want none after a whole-session reject", smCtx.Flows)
	}
	// The gNB did not pass the NAS-PDU to the UE (TS 38.413 §8.2.3.2)
	// — the procedure is aborted: T3591 stopped, pending state gone,
	// no NAS cleanup sent.
	if smCtx.PendingProc != "" || len(smCtx.PendingN1) != 0 || len(smCtx.PendingN2) != 0 || len(smCtx.PendingModQFIs) != 0 {
		t.Fatalf("pending state must be cleared, got proc=%q n1=%d n2=%d qfis=%v",
			smCtx.PendingProc, len(smCtx.PendingN1), len(smCtx.PendingN2), smCtx.PendingModQFIs)
	}
	if len(r.sched.cancels) == 0 || r.sched.cancels[len(r.sched.cancels)-1].timerID != TimerT3591 {
		t.Fatalf("T3591 must be cancelled on whole-session reject")
	}
	if len(r.amf.n1s) != 0 {
		t.Fatalf("no NAS is owed to a UE that never received the command")
	}
}
