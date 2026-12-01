// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// handler_qer_test.go — wire-level conformance for the Session-AMBR
// QER path: §7.5.2.5 Create QER at Establishment reaches the
// dataplane hook with the exact §8.2.8 kbps values and is chained
// into the PDRs; §7.5.4.5 Update QER at Modification replaces the
// MBR on the session-level QER.
package pfcp

import (
	"net"
	"testing"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// establishWithQER drives one §7.5.2 Establishment shaped like the
// SMF's real request: two PDRs (UL CH=1, DL UE-IP), two FARs, and the
// session-level Session-AMBR QER referenced by both PDRs.
func (r *rig) establishWithQER(t *testing.T, imsi string, cpSEID uint64, mbrUL, mbrDL uint64) *genpfcp.SessionEstablishmentResponse {
	t.Helper()
	qerRef := []genpfcp.QERID{{Value: 1}}
	req := &genpfcp.SessionEstablishmentRequest{
		NodeID:  genpfcp.NodeID{Type: 0, IPv4: net.ParseIP("127.0.0.1").To4()},
		CPFSEID: genpfcp.FSEID{SEID: cpSEID, IPv4: net.ParseIP("127.0.0.1").To4()},
		UserID:  &genpfcp.UserID{SUPI: imsi, NAI: "5"},
		CreatePDR: []genpfcp.CreatePDR{
			{
				PDRID:      genpfcp.PacketDetectionRuleID{Value: 1},
				Precedence: genpfcp.Precedence{Value: 255},
				PDI: genpfcp.PDI{
					SourceInterface: genpfcp.SourceInterface{Value: 0}, // Access (UL)
					FTEID:           &runtime.FTEID{CH: true},
				},
				FARID: &genpfcp.FARID{Value: 1},
				QERID: qerRef,
			},
			{
				PDRID:      genpfcp.PacketDetectionRuleID{Value: 2},
				Precedence: genpfcp.Precedence{Value: 255},
				PDI: genpfcp.PDI{
					SourceInterface: genpfcp.SourceInterface{Value: 1}, // Core (DL)
					UEIPAddress: []genpfcp.UEIPAddress{{
						IPv4:                net.ParseIP("10.45.0.1").To4(),
						SourceOrDestination: true,
					}},
				},
				FARID: &genpfcp.FARID{Value: 2},
				QERID: qerRef,
			},
		},
		CreateFAR: []genpfcp.CreateFAR{
			{FARID: genpfcp.FARID{Value: 1}, ApplyAction: genpfcp.ApplyAction{FORW: 1}},
			{FARID: genpfcp.FARID{Value: 2}, ApplyAction: genpfcp.ApplyAction{BUFF: 1}},
		},
		CreateQER: []genpfcp.CreateQER{{
			QERID:      genpfcp.QERID{Value: 1},
			GateStatus: genpfcp.GateStatus{ULGate: genpfcp.GateStatusUlOpen, DLGate: genpfcp.GateStatusDlOpen},
			MBR:        &genpfcp.MBR{UL: mbrUL, DL: mbrDL},
		}},
	}
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionEstablishmentRequest,
		SEID:    0,
		IEs:     mustIEs(t, req),
	})
	if err != nil {
		t.Fatalf("establishment request: %v", err)
	}
	var resp genpfcp.SessionEstablishmentResponse
	if err := resp.Decode(raw); err != nil {
		t.Fatalf("establishment response decode: %v", err)
	}
	if resp.Cause.Value != CauseRequestAccepted {
		t.Fatalf("establishment cause=%d, want %d", resp.Cause.Value, CauseRequestAccepted)
	}
	return &resp
}

// TestPFCP_CreateQER_SessionAMBRReachesDataplane — the §7.5.2.5
// Create QER lands in the dataplane hook with the §8.2.8 kbps MBR and
// open gates, and both PDRs are chained to it (Table 7.5.2.5-1: "the
// Session-AMBR, for a QER that is referenced by all the PDRs of the
// non-GBR QoS flows of a PDU session").
func TestPFCP_CreateQER_SessionAMBRReachesDataplane(t *testing.T) {
	r := newRig(t)
	r.establishWithQER(t, "001010000000201", 0x2001, 100_000, 200_000)

	r.hook.mu.Lock()
	defer r.hook.mu.Unlock()
	if len(r.hook.addQERs) != 1 {
		t.Fatalf("AddQER calls = %d, want 1", len(r.hook.addQERs))
	}
	q := r.hook.addQERs[0]
	if q.imsi != "001010000000201" || q.pduSessionID != 5 {
		t.Fatalf("AddQER keyed (%s,%d), want (001010000000201,5)", q.imsi, q.pduSessionID)
	}
	if q.qerID != 1 {
		t.Fatalf("AddQER qerID = %d, want 1", q.qerID)
	}
	if q.mbrUL != 100_000 || q.mbrDL != 200_000 {
		t.Fatalf("AddQER MBR = %d/%d kbps, want 100000/200000 (§8.2.8)", q.mbrUL, q.mbrDL)
	}
	if q.gateUL != 0 || q.gateDL != 0 {
		t.Fatalf("AddQER gates = %d/%d, want open/open (§8.2.7)", q.gateUL, q.gateDL)
	}
	if len(r.hook.pdrQERIDs) != 2 || r.hook.pdrQERIDs[0] != 1 || r.hook.pdrQERIDs[1] != 1 {
		t.Fatalf("PDR→QER chaining = %v, want [1 1] (both PDRs reference the session QER)",
			r.hook.pdrQERIDs)
	}
}

// TestPFCP_UpdateQER_ModifiedSessionAMBR — §7.5.4.5: a Session
// Modification carrying Update QER (QER ID + new MBR only, per
// Table 7.5.4.5-1 NOTE 1) reconfigures the dataplane meter.
func TestPFCP_UpdateQER_ModifiedSessionAMBR(t *testing.T) {
	r := newRig(t)
	resp := r.establishWithQER(t, "001010000000202", 0x2002, 100_000, 200_000)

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
		t.Fatalf("modification request: %v", err)
	}
	var mresp genpfcp.SessionModificationResponse
	if err := mresp.Decode(raw); err != nil {
		t.Fatalf("modification response decode: %v", err)
	}
	if mresp.Cause.Value != CauseRequestAccepted {
		t.Fatalf("modification cause=%d, want accepted", mresp.Cause.Value)
	}

	r.hook.mu.Lock()
	defer r.hook.mu.Unlock()
	if len(r.hook.updateQERs) != 1 {
		t.Fatalf("UpdateQER calls = %d, want 1", len(r.hook.updateQERs))
	}
	u := r.hook.updateQERs[0]
	if u.imsi != "001010000000202" || u.qerID != 1 {
		t.Fatalf("UpdateQER keyed (%s, qer=%d), want (001010000000202, 1)", u.imsi, u.qerID)
	}
	if u.mbrUL != 50_000 || u.mbrDL != 80_000 {
		t.Fatalf("UpdateQER MBR = %d/%d kbps, want 50000/80000 (§8.2.8)", u.mbrUL, u.mbrDL)
	}
}
