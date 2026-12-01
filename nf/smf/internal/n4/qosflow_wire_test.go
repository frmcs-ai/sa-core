// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Wire-level tests for the dedicated-QoS-flow N4 legs: per-flow PDR
// pairs with SDF Filter (TS 29.244 §8.2.5) + QFI and per-flow QERs
// with MBR/GBR (§8.2.8/§8.2.9), installed via §7.5.4.2 Create-* in
// Session Modification (CreateQoSFlows), removed via §7.5.4.6/§7.5.4.9
// (ReleaseQoSFlows), and riding §7.5.2 Establishment on the recovery /
// establishment-time-rules path. Assertions decode the captured wire
// bytes through the generated codec.
package n4

import (
	"context"
	"net/netip"
	"testing"

	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
)

func videoFlow() QoSFlowParams {
	return QoSFlowParams{
		QFI:         2,
		ULPDRID:     104,
		DLPDRID:     105,
		QERID:       2,
		Precedence:  101,
		ULFlowDescs: []string{"permit in 17 from any to 192.168.10.5 5004"},
		DLFlowDescs: []string{"permit out 17 from 192.168.10.5 to any 5004"},
		MBRULKbps:   20_000,
		MBRDLKbps:   20_000,
		GBRULKbps:   20_000,
		GBRDLKbps:   20_000,
	}
}

func TestCreateQoSFlows_WireShape(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	if err := c.CreateQoSFlows(context.Background(), 0x77, "internet", []QoSFlowParams{videoFlow()}); err != nil {
		t.Fatalf("CreateQoSFlows: %v", err)
	}
	req := upf.lastModification(t)

	if len(req.CreatePDR) != 2 {
		t.Fatalf("CreatePDR count = %d, want the UL/DL pair", len(req.CreatePDR))
	}
	ul, dl := req.CreatePDR[0], req.CreatePDR[1]
	if ul.PDRID.Value != 104 || dl.PDRID.Value != 105 {
		t.Fatalf("PDR IDs = %d/%d, want 104/105", ul.PDRID.Value, dl.PDRID.Value)
	}
	if ul.PDI.SourceInterface.Value != pfcp.SourceInterfaceAccess ||
		dl.PDI.SourceInterface.Value != pfcp.SourceInterfaceCore {
		t.Fatalf("source interfaces = %d/%d, want ACCESS/CORE (§8.2.10)",
			ul.PDI.SourceInterface.Value, dl.PDI.SourceInterface.Value)
	}
	if ul.Precedence.Value != 101 || dl.Precedence.Value != 101 {
		t.Fatalf("precedence = %d/%d, want the PCC rule's 101", ul.Precedence.Value, dl.Precedence.Value)
	}
	// SDF Filter (§8.2.5 FD): the direction-oriented flow description.
	if len(ul.PDI.SDFFilter) != 1 || ul.PDI.SDFFilter[0].FlowDescription != "permit in 17 from any to 192.168.10.5 5004" {
		t.Fatalf("UL SDF = %+v", ul.PDI.SDFFilter)
	}
	if len(dl.PDI.SDFFilter) != 1 || dl.PDI.SDFFilter[0].FlowDescription != "permit out 17 from 192.168.10.5 to any 5004" {
		t.Fatalf("DL SDF = %+v", dl.PDI.SDFFilter)
	}
	// QFI in both PDIs (UL demux per §7.5.2.2; DL keys the GTP-U PDU
	// Session Container QFI the UPF stamps on encap).
	if len(ul.PDI.QFI) != 1 || ul.PDI.QFI[0].Value != 2 ||
		len(dl.PDI.QFI) != 1 || dl.PDI.QFI[0].Value != 2 {
		t.Fatalf("PDI QFIs = %v/%v, want [2]/[2]", ul.PDI.QFI, dl.PDI.QFI)
	}
	// No F-TEID / UE IP on per-flow PDRs — the session demux keys stay
	// owned by the default PDR pair (see QoSFlowParams doc).
	if ul.PDI.FTEID != nil || len(dl.PDI.UEIPAddress) != 0 {
		t.Fatalf("per-flow PDRs must not repeat session demux keys (F-TEID=%v, UE-IP=%v)",
			ul.PDI.FTEID, dl.PDI.UEIPAddress)
	}
	// The flow PDRs reuse the session FARs and reference the flow QER.
	if ul.FARID.Value != 1 || dl.FARID.Value != 2 {
		t.Fatalf("FAR refs = %d/%d, want 1/2", ul.FARID.Value, dl.FARID.Value)
	}
	if len(ul.QERID) != 1 || ul.QERID[0].Value != 2 || len(dl.QERID) != 1 || dl.QERID[0].Value != 2 {
		t.Fatalf("QER refs = %v/%v, want [2]/[2]", ul.QERID, dl.QERID)
	}
	if ul.OuterHeaderRemoval == nil || dl.OuterHeaderRemoval != nil {
		t.Fatalf("outer header removal must be UL-only")
	}

	if len(req.CreateQER) != 1 {
		t.Fatalf("CreateQER count = %d, want 1", len(req.CreateQER))
	}
	q := req.CreateQER[0]
	if q.QERID.Value != 2 || q.QFI == nil || q.QFI.Value != 2 {
		t.Fatalf("QER = id %d qfi %v, want 2/2", q.QERID.Value, q.QFI)
	}
	if q.MBR == nil || q.MBR.UL != 20_000 || q.MBR.DL != 20_000 {
		t.Fatalf("QER MBR = %+v, want 20000/20000 kbps (§8.2.8)", q.MBR)
	}
	if q.GBR == nil || q.GBR.UL != 20_000 || q.GBR.DL != 20_000 {
		t.Fatalf("QER GBR = %+v, want 20000/20000 kbps (§8.2.9)", q.GBR)
	}
}

func TestReleaseQoSFlows_WireShape(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	if err := c.ReleaseQoSFlows(context.Background(), 0x77, []QoSFlowParams{videoFlow()}); err != nil {
		t.Fatalf("ReleaseQoSFlows: %v", err)
	}
	req := upf.lastModification(t)
	if len(req.RemovePDR) != 2 ||
		req.RemovePDR[0].PDRID.Value != 104 || req.RemovePDR[1].PDRID.Value != 105 {
		t.Fatalf("RemovePDR = %+v, want IDs 104+105 (§7.5.4.6)", req.RemovePDR)
	}
	if len(req.RemoveQER) != 1 || req.RemoveQER[0].QERID.Value != 2 {
		t.Fatalf("RemoveQER = %+v, want ID 2 (§7.5.4.9)", req.RemoveQER)
	}
	if len(req.CreatePDR) != 0 || len(req.CreateQER) != 0 {
		t.Fatalf("release must not create rules")
	}
}

// TestEstablish_WithFlows — establishment-time PCC rules / recovery:
// the dedicated flows ride the §7.5.2 Establishment Request after the
// default PDR pair, and an empty flow list leaves the legacy shape
// untouched (2 PDRs, 1 QER).
func TestEstablish_WithFlows(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	_, err := c.EstablishSession(context.Background(), EstablishParams{
		DefaultQFI:   1,
		CPSEID:       1,
		SUPI:         "imsi-001010000000001",
		PDUSessionID: 5,
		UEIP:         netip.MustParseAddr("10.45.0.1"),
		DNN:          "internet",
		AmbrULKbps:   100_000,
		AmbrDLKbps:   200_000,
		Flows:        []QoSFlowParams{videoFlow()},
	})
	if err != nil {
		t.Fatalf("EstablishSession: %v", err)
	}
	req := upf.lastEstablish(t)
	if len(req.CreatePDR) != 4 {
		t.Fatalf("CreatePDR count = %d, want default pair + flow pair", len(req.CreatePDR))
	}
	if len(req.CreateQER) != 2 {
		t.Fatalf("CreateQER count = %d, want session QER + flow QER", len(req.CreateQER))
	}
	if req.CreatePDR[0].PDRID.Value != 1 || req.CreatePDR[1].PDRID.Value != 2 {
		t.Fatalf("default PDRs must come first: %d/%d",
			req.CreatePDR[0].PDRID.Value, req.CreatePDR[1].PDRID.Value)
	}
	if req.CreatePDR[2].PDRID.Value != 104 || req.CreatePDR[3].PDRID.Value != 105 {
		t.Fatalf("flow PDRs = %d/%d, want 104/105",
			req.CreatePDR[2].PDRID.Value, req.CreatePDR[3].PDRID.Value)
	}
	if req.CreateQER[1].QERID.Value != 2 || req.CreateQER[1].GBR == nil {
		t.Fatalf("flow QER = %+v, want ID 2 with GBR", req.CreateQER[1])
	}
}
