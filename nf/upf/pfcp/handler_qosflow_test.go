// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// handler_qosflow_test.go — wire-level conformance for the dedicated
// QoS-flow shape the SMF signals: multiple PDR/QER pairs with SDF
// filters (TS 29.244 §8.2.5, multi-SDF per PDR) + QFI, arriving via
// §7.5.4.2 Create-* in Session Modification; §7.5.4.6/§7.5.4.9
// removal; and the session-level QER (ID 1) programming the C
// dataplane's per-session AMBR meter alongside its own rte_meter so
// dedicated non-GBR flows stay under Session-AMBR policing.
package pfcp

import (
	"testing"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
)

const (
	flowULDesc = "permit in 17 from any to 192.168.10.5 5004"
	flowDLDesc = "permit out 17 from 192.168.10.5 to any 5004"
)

// modifyWithFlow drives one §7.5.4 Modification carrying the SMF's
// per-flow Create PDR pair (SDF filter + QFI, no F-TEID/UE-IP) + the
// per-flow QER with MBR and GBR.
func (r *rig) modifyWithFlow(t *testing.T, upSEID uint64) *genpfcp.SessionModificationResponse {
	t.Helper()
	qerRef := []genpfcp.QERID{{Value: 2}}
	qfi := []genpfcp.QFI{{Value: 2}}
	mod := &genpfcp.SessionModificationRequest{
		CreatePDR: []genpfcp.CreatePDR{
			{
				PDRID:      genpfcp.PacketDetectionRuleID{Value: 104},
				Precedence: genpfcp.Precedence{Value: 101},
				PDI: genpfcp.PDI{
					SourceInterface: genpfcp.SourceInterface{Value: 0}, // Access (UL)
					SDFFilter:       []genpfcp.SDFFilter{{FlowDescription: flowULDesc}},
					QFI:             qfi,
				},
				FARID: &genpfcp.FARID{Value: 1},
				QERID: qerRef,
			},
			{
				PDRID:      genpfcp.PacketDetectionRuleID{Value: 105},
				Precedence: genpfcp.Precedence{Value: 101},
				PDI: genpfcp.PDI{
					SourceInterface: genpfcp.SourceInterface{Value: 1}, // Core (DL)
					// Multi-SDF: two descriptions on one PDR (§7.5.2.2
					// "several IEs ... to represent multiple SDF filters").
					SDFFilter: []genpfcp.SDFFilter{
						{FlowDescription: flowDLDesc},
						{FlowDescription: "permit out 17 from 192.168.10.6 to any 5006"},
					},
					QFI: qfi,
				},
				FARID: &genpfcp.FARID{Value: 2},
				QERID: qerRef,
			},
		},
		CreateQER: []genpfcp.CreateQER{{
			QERID:      genpfcp.QERID{Value: 2},
			GateStatus: genpfcp.GateStatus{ULGate: genpfcp.GateStatusUlOpen, DLGate: genpfcp.GateStatusDlOpen},
			MBR:        &genpfcp.MBR{UL: 20_000, DL: 20_000},
			GBR:        &genpfcp.GBR{UL: 20_000, DL: 20_000},
			QFI:        &genpfcp.QFI{Value: 2},
		}},
	}
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionModificationRequest,
		SEID:    upSEID,
		IEs:     mustIEs(t, mod),
	})
	if err != nil {
		t.Fatalf("modification request: %v", err)
	}
	var resp genpfcp.SessionModificationResponse
	if err := resp.Decode(raw); err != nil {
		t.Fatalf("modification response decode: %v", err)
	}
	if resp.Cause.Value != CauseRequestAccepted {
		t.Fatalf("modification cause=%d, want accepted", resp.Cause.Value)
	}
	return &resp
}

// TestPFCP_DedicatedFlow_MultiPDRWithSDFAndQFI — the per-flow PDR
// pair reaches the dataplane hook with the SDF filter list (newline-
// joined for the C parser), the QFI, the rule precedence and the
// per-flow QER (MBR + GBR, §8.2.8/§8.2.9).
func TestPFCP_DedicatedFlow_MultiPDRWithSDFAndQFI(t *testing.T) {
	r := newRig(t)
	resp := r.establishWithQER(t, "001010000000301", 0x3001, 100_000, 200_000)
	r.modifyWithFlow(t, resp.UPFSEID.SEID)

	r.hook.mu.Lock()
	defer r.hook.mu.Unlock()

	// 2 default PDRs from establishment + the 2 per-flow PDRs.
	if len(r.hook.addPDRs) != 4 {
		t.Fatalf("AddPDR calls = %d, want 4", len(r.hook.addPDRs))
	}
	ul, dl := r.hook.addPDRs[2], r.hook.addPDRs[3]
	if ul.pdrID != 104 || ul.pdiSource != 0 || ul.qfi != 2 || ul.precedence != 101 {
		t.Fatalf("UL flow PDR = %+v, want id=104 src=0 qfi=2 prec=101", ul)
	}
	if ul.sdf != flowULDesc {
		t.Fatalf("UL SDF = %q, want %q", ul.sdf, flowULDesc)
	}
	if ul.farID != 1 || ul.qerID != 2 {
		t.Fatalf("UL flow PDR refs FAR=%d QER=%d, want 1/2", ul.farID, ul.qerID)
	}
	if dl.pdrID != 105 || dl.pdiSource != 1 || dl.qfi != 2 {
		t.Fatalf("DL flow PDR = %+v, want id=105 src=1 qfi=2", dl)
	}
	// Multi-SDF: BOTH descriptions forwarded, newline-joined.
	wantDL := flowDLDesc + "\npermit out 17 from 192.168.10.6 to any 5006"
	if dl.sdf != wantDL {
		t.Fatalf("DL SDF = %q, want %q (multi-SDF join)", dl.sdf, wantDL)
	}

	// The per-flow QER carries QFI + MBR + GBR into the dataplane.
	if len(r.hook.addQERs) != 2 {
		t.Fatalf("AddQER calls = %d, want session + flow QER", len(r.hook.addQERs))
	}
	fq := r.hook.addQERs[1]
	if fq.qerID != 2 || fq.qfi != 2 {
		t.Fatalf("flow QER = id %d qfi %d, want 2/2", fq.qerID, fq.qfi)
	}
	if fq.mbrUL != 20_000 || fq.gbrUL != 20_000 || fq.gbrDL != 20_000 {
		t.Fatalf("flow QER rates = MBR %d GBR %d/%d, want 20000 each (§8.2.8/§8.2.9)",
			fq.mbrUL, fq.gbrUL, fq.gbrDL)
	}
}

// TestPFCP_SessionQER_ProgramsSessionAMBRMeter — installing the
// session-level QER (ID 1, MBR, no QFI) also programs the per-session
// AMBR meter, so per-flow PDRs referencing their own QER remain under
// Session-AMBR policing (TS 23.501 §5.7.1.6; §5.7.3 exempts GBR).
func TestPFCP_SessionQER_ProgramsSessionAMBRMeter(t *testing.T) {
	r := newRig(t)
	resp := r.establishWithQER(t, "001010000000302", 0x3002, 100_000, 200_000)

	r.hook.mu.Lock()
	got := append([]ambrCall(nil), r.hook.sessionAMBRs...)
	r.hook.mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("SetSessionAMBR calls = %d, want 1 (from QER-1 install)", len(got))
	}
	if got[0].imsi != "001010000000302" || got[0].ul != 100_000 || got[0].dl != 200_000 {
		t.Fatalf("session AMBR = %+v, want (001010000000302, 100000, 200000)", got[0])
	}

	// A per-flow QER (ID != 1, QFI set) must NOT touch the session meter.
	r.modifyWithFlow(t, resp.UPFSEID.SEID)
	r.hook.mu.Lock()
	n := len(r.hook.sessionAMBRs)
	r.hook.mu.Unlock()
	if n != 1 {
		t.Fatalf("SetSessionAMBR calls after flow QER = %d, want still 1", n)
	}

	// An updated session QER (§7.5.4.5) reprograms the meter.
	mod := &genpfcp.SessionModificationRequest{
		UpdateQER: []genpfcp.UpdateQER{{
			QERID: genpfcp.QERID{Value: 1},
			MBR:   &genpfcp.MBR{UL: 50_000, DL: 80_000},
		}},
	}
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionModificationRequest,
		SEID:    resp.UPFSEID.SEID,
		IEs:     mustIEs(t, mod),
	})
	if err != nil {
		t.Fatalf("update QER request: %v", err)
	}
	var mresp genpfcp.SessionModificationResponse
	if err := mresp.Decode(raw); err != nil || mresp.Cause.Value != CauseRequestAccepted {
		t.Fatalf("update QER response: %v cause=%d", err, mresp.Cause.Value)
	}
	r.hook.mu.Lock()
	defer r.hook.mu.Unlock()
	if len(r.hook.sessionAMBRs) != 2 || r.hook.sessionAMBRs[1].ul != 50_000 {
		t.Fatalf("session AMBR after update = %+v, want a second call with 50000", r.hook.sessionAMBRs)
	}
}

// TestPFCP_DedicatedFlow_Removal — §7.5.4.6 Remove PDR + §7.5.4.9
// Remove QER tear exactly the flow's rules out of the dataplane.
func TestPFCP_DedicatedFlow_Removal(t *testing.T) {
	r := newRig(t)
	resp := r.establishWithQER(t, "001010000000303", 0x3003, 100_000, 200_000)
	r.modifyWithFlow(t, resp.UPFSEID.SEID)

	mod := &genpfcp.SessionModificationRequest{
		RemovePDR: []genpfcp.RemovePDR{
			{PDRID: genpfcp.PacketDetectionRuleID{Value: 104}},
			{PDRID: genpfcp.PacketDetectionRuleID{Value: 105}},
		},
		RemoveQER: []genpfcp.RemoveQER{{QERID: genpfcp.QERID{Value: 2}}},
	}
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionModificationRequest,
		SEID:    resp.UPFSEID.SEID,
		IEs:     mustIEs(t, mod),
	})
	if err != nil {
		t.Fatalf("removal request: %v", err)
	}
	var mresp genpfcp.SessionModificationResponse
	if err := mresp.Decode(raw); err != nil || mresp.Cause.Value != CauseRequestAccepted {
		t.Fatalf("removal response: %v cause=%d", err, mresp.Cause.Value)
	}

	r.hook.mu.Lock()
	defer r.hook.mu.Unlock()
	if len(r.hook.removedPDRs) != 2 || r.hook.removedPDRs[0] != 104 || r.hook.removedPDRs[1] != 105 {
		t.Fatalf("removed PDRs = %v, want [104 105]", r.hook.removedPDRs)
	}
	if len(r.hook.removedQERs) != 1 || r.hook.removedQERs[0] != 2 {
		t.Fatalf("removed QERs = %v, want [2]", r.hook.removedQERs)
	}
}
