// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// handler_ulcl_test.go — wire-level conformance for the ULCL topology
// (TS 23.501 §5.6.4.2 via the TS 29.244 §5.17.2 primitives) across
// TWO UPF PFCP endpoints: the anchor (collapsed ULCL + PSA1, §5.17.2
// NOTE 2) and a local PSA (PSA2). Exercises exactly the shapes the
// SMF's internal/n4/ulcl.go emits and asserts, at the ManagerHook
// seam, what the UP function installs:
//
//   - a Session Modification Create PDR with a CH=1 F-TEID allocates
//     a SECOND tunnel endpoint (the anchor's N9) for an existing
//     session and registers it as a demux key — the same mechanism
//     as two sessions with distinct N3 TEIDs (§8.2.3, §7.5.3);
//   - a FAR's Outer Header Creation (§8.2.56) toward an arbitrary
//     GTP-U peer — here the OTHER UPF's N9 endpoint — is accepted
//     and handed to the dataplane hook with the exact TEID/IP
//     (UPF→UPF forwarding is bookkept identically to the gNB
//     tunnel);
//   - §5.17.2 removal (Remove PDR ×2 + Remove FAR) releases exactly
//     the classifier's rules.
package pfcp

import (
	"net"
	"testing"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// modify sends one §7.5.4 Session Modification and returns the
// decoded response (asserting cause accepted).
func (r *rig) modify(t *testing.T, upSEID uint64, req *genpfcp.SessionModificationRequest) *genpfcp.SessionModificationResponse {
	t.Helper()
	raw, err := r.cp.SendRequest(r.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionModificationRequest,
		SEID:    upSEID,
		IEs:     mustIEs(t, req),
	})
	if err != nil {
		t.Fatalf("modification request: %v", err)
	}
	var resp genpfcp.SessionModificationResponse
	if err := resp.Decode(raw); err != nil {
		t.Fatalf("modification response decode: %v", err)
	}
	if resp.Cause.Value != CauseRequestAccepted {
		t.Fatalf("modification cause=%d, want %d", resp.Cause.Value, CauseRequestAccepted)
	}
	return &resp
}

func TestPFCP_ULCL_TwoUPFTopology(t *testing.T) {
	anchor := newRig(t) // collapsed ULCL + PSA1 (TS 29.244 §5.17.2 NOTE 2)
	local := newRig(t)  // PSA2 at the DNAI

	const imsi = "001010000000201"

	// 1. Ordinary anchor session (default UL PDR CH=1 → N3 TEID).
	est := anchor.establish(t, imsi, 0x2001, nil)
	anchorSEID := est.UPFSEID.SEID
	n3TEID := est.CreatedPDR[0].FTEID.TEID

	// 2. Anchor-side ULCL DL PDR (internal/n4 CreateULCLDownlink):
	//    source CORE, F-TEID CH=1 — the anchor must allocate its N9
	//    endpoint in the §7.5.5 response and install it as a demux
	//    key, exactly like a second session's N3 TEID.
	dlResp := anchor.modify(t, anchorSEID, &genpfcp.SessionModificationRequest{
		CreatePDR: []genpfcp.CreatePDR{{
			PDRID:      genpfcp.PacketDetectionRuleID{Value: 301},
			Precedence: genpfcp.Precedence{Value: 255},
			PDI: genpfcp.PDI{
				SourceInterface: genpfcp.SourceInterface{Value: genpfcp.SourceInterfaceCore},
				FTEID:           &runtime.FTEID{CH: true},
			},
			OuterHeaderRemoval: &genpfcp.OuterHeaderRemoval{Value: []byte{0}},
			FARID:              &genpfcp.FARID{Value: 1},
		}},
	})
	if len(dlResp.CreatedPDR) != 1 || dlResp.CreatedPDR[0].FTEID == nil {
		t.Fatalf("ULCL DL PDR: no Created PDR F-TEID in modification response (§7.5.5): %+v", dlResp.CreatedPDR)
	}
	ulclN9TEID := dlResp.CreatedPDR[0].FTEID.TEID
	if ulclN9TEID == 0 || ulclN9TEID == n3TEID {
		t.Fatalf("ULCL N9 TEID=%#x, want nonzero and distinct from N3 TEID %#x", ulclN9TEID, n3TEID)
	}
	// The N9 TEID must be a registered demux key alongside the N3 one
	// — two tunnels into one session, same mechanism as two UEs.
	teids := anchor.hook.teids()
	if len(teids) != 2 || teids[0] != n3TEID || teids[1] != ulclN9TEID {
		t.Fatalf("anchor registered TEIDs %v, want [%#x %#x]", teids, n3TEID, ulclN9TEID)
	}
	// Direction demux (TS 29.244 §5.17.2): the N3 key came from a
	// Source-Interface-ACCESS PDR → UL(0); the N9 key came from the
	// Source-Interface-CORE PDR (the PSA2→ULCL return leg) → DL(1),
	// so GTP-U ingress on N9 runs the DL pipeline instead of being
	// misclassified as UL.
	dirs := anchor.hook.teidDirs()
	if len(dirs) != 2 || dirs[0] != 0 || dirs[1] != 1 {
		t.Fatalf("anchor TEID directions %v, want [0(UL/N3) 1(DL/N9)]", dirs)
	}

	// 3. PSA2 session on the local UPF (internal/n4 EstablishLocalPSA):
	//    UL PDR CH=1 (PSA2 allocates its N9 endpoint), DL FAR with
	//    Outer Header Creation toward the ANCHOR's N9 F-TEID.
	psaReq := &genpfcp.SessionEstablishmentRequest{
		NodeID:  genpfcp.NodeID{Type: 0, IPv4: net.ParseIP("127.0.0.1").To4()},
		CPFSEID: genpfcp.FSEID{SEID: 0x2002, IPv4: net.ParseIP("127.0.0.1").To4()},
		UserID:  &genpfcp.UserID{SUPI: imsi, NAI: "5"},
		CreatePDR: []genpfcp.CreatePDR{
			{
				PDRID:      genpfcp.PacketDetectionRuleID{Value: 1},
				Precedence: genpfcp.Precedence{Value: 255},
				PDI: genpfcp.PDI{
					SourceInterface: genpfcp.SourceInterface{Value: genpfcp.SourceInterfaceAccess},
					FTEID:           &runtime.FTEID{CH: true},
				},
				OuterHeaderRemoval: &genpfcp.OuterHeaderRemoval{Value: []byte{0}},
				FARID:              &genpfcp.FARID{Value: 1},
			},
			{
				PDRID:      genpfcp.PacketDetectionRuleID{Value: 2},
				Precedence: genpfcp.Precedence{Value: 255},
				PDI: genpfcp.PDI{
					SourceInterface: genpfcp.SourceInterface{Value: genpfcp.SourceInterfaceCore},
					UEIPAddress:     []runtime.UEIPAddress{{IPv4: net.ParseIP("10.45.0.9").To4(), SourceOrDestination: true}},
				},
				FARID: &genpfcp.FARID{Value: 2},
			},
		},
		CreateFAR: []genpfcp.CreateFAR{
			{
				FARID:       genpfcp.FARID{Value: 1},
				ApplyAction: genpfcp.ApplyAction{FORW: 1},
				ForwardingParameters: &genpfcp.ForwardingParameters{
					DestinationInterface: genpfcp.DestinationInterface{Value: genpfcp.DestinationInterfaceCore},
				},
			},
			{
				FARID:       genpfcp.FARID{Value: 2},
				ApplyAction: genpfcp.ApplyAction{FORW: 1},
				ForwardingParameters: &genpfcp.ForwardingParameters{
					DestinationInterface: genpfcp.DestinationInterface{Value: genpfcp.DestinationInterfaceAccess},
					OuterHeaderCreation: &genpfcp.OuterHeaderCreation{
						Description: runtime.OHCDescGTPUUDPIPv4,
						TEID:        ulclN9TEID,
						IPv4:        net.ParseIP("127.0.0.1").To4(),
					},
				},
			},
		},
	}
	raw, err := local.cp.SendRequest(local.upfAt, EncodedMessage{
		MsgType: genpfcp.MessageTypeSessionEstablishmentRequest,
		SEID:    0,
		IEs:     mustIEs(t, psaReq),
	})
	if err != nil {
		t.Fatalf("psa establishment: %v", err)
	}
	var psaResp genpfcp.SessionEstablishmentResponse
	if err := psaResp.Decode(raw); err != nil {
		t.Fatalf("psa establishment decode: %v", err)
	}
	if psaResp.Cause.Value != CauseRequestAccepted {
		t.Fatalf("psa establishment cause=%d", psaResp.Cause.Value)
	}
	if len(psaResp.CreatedPDR) != 1 || psaResp.CreatedPDR[0].FTEID == nil {
		t.Fatalf("psa establishment: no Created PDR N9 F-TEID: %+v", psaResp.CreatedPDR)
	}
	psaN9TEID := psaResp.CreatedPDR[0].FTEID.TEID
	// PSA2's DL FAR must carry the anchor's N9 endpoint verbatim —
	// UPF→UPF Outer Header Creation, bookkept like the gNB tunnel.
	local.hook.mu.Lock()
	psaFARs := append([]farCall(nil), local.hook.addFARs...)
	local.hook.mu.Unlock()
	if len(psaFARs) != 2 {
		t.Fatalf("psa AddFAR calls=%d, want 2", len(psaFARs))
	}
	if psaFARs[1].ohcType != 1 || psaFARs[1].teid != ulclN9TEID || psaFARs[1].peerAddr != 0x7F000001 {
		t.Fatalf("psa DL FAR = %+v, want OHC GTP-U/IPv4 toward anchor N9 TEID %#x @127.0.0.1",
			psaFARs[1], ulclN9TEID)
	}

	// 4. Anchor breakout leg (internal/n4 CreateULCLUplink): SDF-
	//    filtered UL PDR at the rule's precedence + FAR with Outer
	//    Header Creation toward PSA2's N9 F-TEID.
	const sdf = "permit in ip from any to 10.60.0.0/24"
	anchor.modify(t, anchorSEID, &genpfcp.SessionModificationRequest{
		CreateFAR: []genpfcp.CreateFAR{{
			FARID:       genpfcp.FARID{Value: 16},
			ApplyAction: genpfcp.ApplyAction{FORW: 1},
			ForwardingParameters: &genpfcp.ForwardingParameters{
				DestinationInterface: genpfcp.DestinationInterface{Value: genpfcp.DestinationInterfaceCore},
				OuterHeaderCreation: &genpfcp.OuterHeaderCreation{
					Description: runtime.OHCDescGTPUUDPIPv4,
					TEID:        psaN9TEID,
					IPv4:        net.ParseIP("127.0.0.1").To4(),
				},
			},
		}},
		CreatePDR: []genpfcp.CreatePDR{{
			PDRID:      genpfcp.PacketDetectionRuleID{Value: 300},
			Precedence: genpfcp.Precedence{Value: 120},
			PDI: genpfcp.PDI{
				SourceInterface: genpfcp.SourceInterface{Value: genpfcp.SourceInterfaceAccess},
				SDFFilter:       []genpfcp.SDFFilter{{FlowDescription: sdf}},
			},
			OuterHeaderRemoval: &genpfcp.OuterHeaderRemoval{Value: []byte{0}},
			FARID:              &genpfcp.FARID{Value: 16},
		}},
	})
	anchor.hook.mu.Lock()
	anchorFARs := append([]farCall(nil), anchor.hook.addFARs...)
	anchorPDRs := append([]pdrCall(nil), anchor.hook.addPDRs...)
	anchor.hook.mu.Unlock()
	breakoutFAR := anchorFARs[len(anchorFARs)-1]
	if breakoutFAR.farID != 16 || breakoutFAR.action != 1 || breakoutFAR.ohcType != 1 ||
		breakoutFAR.teid != psaN9TEID || breakoutFAR.peerAddr != 0x7F000001 {
		t.Fatalf("anchor breakout FAR = %+v, want FORW + OHC toward PSA2 N9 TEID %#x @127.0.0.1",
			breakoutFAR, psaN9TEID)
	}
	breakoutPDR := anchorPDRs[len(anchorPDRs)-1]
	if breakoutPDR.pdrID != 300 || breakoutPDR.precedence != 120 ||
		breakoutPDR.pdiSource != genpfcp.SourceInterfaceAccess ||
		breakoutPDR.farID != 16 || breakoutPDR.sdf != sdf {
		t.Fatalf("anchor breakout PDR = %+v, want PDR 300 prec=120 Access SDF=%q → FAR 16",
			breakoutPDR, sdf)
	}

	// 5. Removal (TS 29.244 §5.17.2): Remove PDR ×2 + Remove FAR
	//    releases exactly the classifier's rules.
	anchor.modify(t, anchorSEID, &genpfcp.SessionModificationRequest{
		RemovePDR: []genpfcp.RemovePDR{
			{PDRID: genpfcp.PacketDetectionRuleID{Value: 300}},
			{PDRID: genpfcp.PacketDetectionRuleID{Value: 301}},
		},
		RemoveFAR: []genpfcp.RemoveFAR{{FARID: genpfcp.FARID{Value: 16}}},
	})
	anchor.hook.mu.Lock()
	removedPDRs := append([]uint16(nil), anchor.hook.removedPDRs...)
	removedFARs := append([]uint32(nil), anchor.hook.removedFARs...)
	anchor.hook.mu.Unlock()
	if len(removedPDRs) != 2 || removedPDRs[0] != 300 || removedPDRs[1] != 301 {
		t.Fatalf("removed PDRs %v, want [300 301]", removedPDRs)
	}
	if len(removedFARs) != 1 || removedFARs[0] != 16 {
		t.Fatalf("removed FARs %v, want [16]", removedFARs)
	}
}
