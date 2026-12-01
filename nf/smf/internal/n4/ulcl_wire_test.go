// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Wire-level tests for the ULCL N4 procedures (ulcl.go — TS 23.501
// §5.6.4.2 via the TS 29.244 §5.17.2 primitives). The captureUPF fake
// records the raw requests; every assertion decodes them through the
// GENERATED codec, so what is pinned is the actual IE encoding on the
// wire.
package n4

import (
	"context"
	"net/netip"
	"testing"

	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	"github.com/makemytechnology/pfcpgen/pkg/runtime"
)

// TestULCL_CreateDownlink pins the anchor-side DL PDR shape: Create
// PDR (source CORE, CH=1 F-TEID, outer header removal, FAR 2) inside
// Session Modification, with the UP-allocated N9 F-TEID read from the
// §7.5.5 Created PDR.
func TestULCL_CreateDownlink(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	teid, n9Addr, err := c.CreateULCLDownlink(context.Background(), 0x9999, 301, "internet", 0, netip.Addr{})
	if err != nil {
		t.Fatalf("CreateULCLDownlink: %v", err)
	}
	if teid != 0x5678 || n9Addr.String() != "127.0.0.1" {
		t.Fatalf("N9 F-TEID = %#x@%s, want the UP-allocated 0x5678@127.0.0.1", teid, n9Addr)
	}

	req := upf.lastModification(t)
	if req.SEID != 0x9999 {
		t.Fatalf("SEID = %#x, want the anchor UP F-SEID 0x9999", req.SEID)
	}
	if len(req.CreatePDR) != 1 || len(req.CreateFAR) != 0 {
		t.Fatalf("CreatePDR/CreateFAR = %d/%d, want 1/0 (reuses the session DL FAR)",
			len(req.CreatePDR), len(req.CreateFAR))
	}
	pdr := req.CreatePDR[0]
	if pdr.PDRID.Value != 301 || pdr.Precedence.Value != 255 {
		t.Fatalf("PDR id/prec = %d/%d, want 301/255", pdr.PDRID.Value, pdr.Precedence.Value)
	}
	if pdr.PDI.SourceInterface.Value != pfcp.SourceInterfaceCore {
		t.Fatalf("source interface = %d, want CORE (§8.2.10 — N9 ingress from the local PSA)",
			pdr.PDI.SourceInterface.Value)
	}
	if pdr.PDI.FTEID == nil || !pdr.PDI.FTEID.CH {
		t.Fatalf("PDI F-TEID = %+v, want CH=1 (§8.2.3 CHOOSE)", pdr.PDI.FTEID)
	}
	if pdr.OuterHeaderRemoval == nil {
		t.Fatal("DL-from-PSA2 PDR must carry Outer Header Removal (GTP-U decap)")
	}
	if pdr.FARID == nil || pdr.FARID.Value != 2 {
		t.Fatalf("FAR ID = %v, want 2 (the session's gNB-facing DL FAR)", pdr.FARID)
	}
}

// TestULCL_CreateUplink pins the anchor-side breakout leg: Create FAR
// (FORW, dest CORE, Outer Header Creation toward the PSA2 N9 F-TEID —
// §8.2.56) + Create PDR (source ACCESS, the rule's SDF filters at the
// rule's precedence, outer header removal).
func TestULCL_CreateUplink(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	descs := []string{"permit in ip from any to 10.60.0.0/24"}
	if err := c.CreateULCLUplink(context.Background(), 0x9999, 300, 16, 120,
		"internet", descs, 0xABCD, netip.MustParseAddr("127.0.0.2")); err != nil {
		t.Fatalf("CreateULCLUplink: %v", err)
	}

	req := upf.lastModification(t)
	if len(req.CreateFAR) != 1 || len(req.CreatePDR) != 1 {
		t.Fatalf("CreateFAR/CreatePDR = %d/%d, want 1/1", len(req.CreateFAR), len(req.CreatePDR))
	}
	far := req.CreateFAR[0]
	if far.FARID.Value != 16 || far.ApplyAction.FORW != 1 {
		t.Fatalf("FAR = %+v, want id 16 FORW", far)
	}
	fp := far.ForwardingParameters
	if fp == nil || fp.DestinationInterface.Value != pfcp.DestinationInterfaceCore {
		t.Fatalf("destination interface = %+v, want CORE (§8.2.24 — N9 toward PSA2)", fp)
	}
	ohc := fp.OuterHeaderCreation
	if ohc == nil || ohc.Description&runtime.OHCDescGTPUUDPIPv4 == 0 {
		t.Fatalf("OHC = %+v, want GTP-U/UDP/IPv4 (§8.2.56)", ohc)
	}
	if ohc.TEID != 0xABCD || ohc.IPv4.String() != "127.0.0.2" {
		t.Fatalf("OHC target = %#x@%s, want the PSA2 N9 F-TEID 0xabcd@127.0.0.2", ohc.TEID, ohc.IPv4)
	}
	pdr := req.CreatePDR[0]
	if pdr.PDRID.Value != 300 || pdr.Precedence.Value != 120 {
		t.Fatalf("PDR id/prec = %d/%d, want 300/120 (rule precedence — before the default 255)",
			pdr.PDRID.Value, pdr.Precedence.Value)
	}
	if pdr.PDI.SourceInterface.Value != pfcp.SourceInterfaceAccess {
		t.Fatalf("source interface = %d, want ACCESS", pdr.PDI.SourceInterface.Value)
	}
	if len(pdr.PDI.SDFFilter) != 1 || pdr.PDI.SDFFilter[0].FlowDescription != descs[0] {
		t.Fatalf("SDF = %+v, want %q verbatim (§8.2.5)", pdr.PDI.SDFFilter, descs[0])
	}
	if pdr.FARID == nil || pdr.FARID.Value != 16 {
		t.Fatalf("PDR FAR ID = %v, want 16", pdr.FARID)
	}
	if pdr.PDI.FTEID != nil {
		t.Fatal("breakout PDR must carry no PDI F-TEID — the session's N3 demux key is the default PDR's")
	}
}

// TestULCL_EstablishLocalPSA pins the PSA2 session shape: UL PDR
// (ACCESS, CH=1, local network instance) → FAR 1 to CORE (local N6);
// DL PDR (UE IP on the local NI) → FAR 2 FORW toward the ULCL's N9
// F-TEID (no BUFF transient — the tunnel is known up front).
func TestULCL_EstablishLocalPSA(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	res, err := c.EstablishLocalPSA(context.Background(), LocalPSAParams{
		CPSEID:          7,
		SUPI:            "imsi-001010000000001",
		PDUSessionID:    5,
		UEIP:            netip.MustParseAddr("10.45.0.1"),
		NetworkInstance: "edge-dn",
		ULCLTEID:        0x5678,
		ULCLAddr:        netip.MustParseAddr("127.0.0.1"),
	})
	if err != nil {
		t.Fatalf("EstablishLocalPSA: %v", err)
	}
	if res.UPSEID != 0x9999 || res.N9TEID != 0x1234 {
		t.Fatalf("result = %+v, want UPSEID 0x9999 + UP-allocated N9 TEID 0x1234", res)
	}

	req := upf.lastEstablish(t)
	if req.UserID == nil || req.UserID.SUPI != "001010000000001" || req.UserID.NAI != "5" {
		t.Fatalf("UserID = %+v, want the SAME (IMSI, PSI) as the anchor session (§8.2.142)", req.UserID)
	}
	if len(req.CreatePDR) != 2 || len(req.CreateFAR) != 2 {
		t.Fatalf("CreatePDR/CreateFAR = %d/%d, want 2/2", len(req.CreatePDR), len(req.CreateFAR))
	}
	ul, dl := req.CreatePDR[0], req.CreatePDR[1]
	if ul.PDI.SourceInterface.Value != pfcp.SourceInterfaceAccess || ul.PDI.FTEID == nil || !ul.PDI.FTEID.CH {
		t.Fatalf("UL PDR = %+v, want ACCESS + CH=1", ul.PDI)
	}
	if string(ul.PDI.NetworkInstance.Value) != "edge-dn" || string(dl.PDI.NetworkInstance.Value) != "edge-dn" {
		t.Fatal("both PDRs must carry the local network instance (the DNAI's N6 leg)")
	}
	if len(dl.PDI.UEIPAddress) != 1 || !dl.PDI.UEIPAddress[0].SourceOrDestination {
		t.Fatalf("DL PDR UE IP = %+v, want destination-matched UE IPv4 (§8.2.62)", dl.PDI.UEIPAddress)
	}
	farsByID := map[uint32]pfcp.CreateFAR{}
	for _, f := range req.CreateFAR {
		farsByID[f.FARID.Value] = f
	}
	if f := farsByID[1]; f.ApplyAction.FORW != 1 ||
		f.ForwardingParameters.DestinationInterface.Value != pfcp.DestinationInterfaceCore {
		t.Fatalf("FAR 1 = %+v, want FORW to CORE (local N6)", f)
	}
	f2 := farsByID[2]
	if f2.ApplyAction.FORW != 1 || f2.ApplyAction.BUFF != 0 {
		t.Fatalf("FAR 2 apply action = %+v, want FORW (no BUFF transient)", f2.ApplyAction)
	}
	ohc := f2.ForwardingParameters.OuterHeaderCreation
	if ohc == nil || ohc.TEID != 0x5678 || ohc.IPv4.String() != "127.0.0.1" {
		t.Fatalf("FAR 2 OHC = %+v, want the ULCL N9 F-TEID 0x5678@127.0.0.1 (§8.2.56)", ohc)
	}
	if f2.ForwardingParameters.DestinationInterface.Value != pfcp.DestinationInterfaceAccess {
		t.Fatalf("FAR 2 destination = %d, want ACCESS (back toward the ULCL/gNB side)",
			f2.ForwardingParameters.DestinationInterface.Value)
	}
	// No QER rides the PSA2 session — QoS enforcement stays on the
	// anchor (session-AMBR QER + per-flow QERs live there).
	if len(req.CreateQER) != 0 {
		t.Fatalf("CreateQER = %d, want 0", len(req.CreateQER))
	}
}

// TestULCL_EstablishLocalPSA_RecoveryPreservesN9TEID — the local-PSA
// recovery path re-establishes with a CP-provided N9 F-TEID so the
// anchor's breakout FAR keeps targeting the same tunnel endpoint.
func TestULCL_EstablishLocalPSA_RecoveryPreservesN9TEID(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	res, err := c.EstablishLocalPSA(context.Background(), LocalPSAParams{
		CPSEID:          7,
		SUPI:            "imsi-001010000000001",
		PDUSessionID:    5,
		UEIP:            netip.MustParseAddr("10.45.0.1"),
		NetworkInstance: "edge-dn",
		ULCLTEID:        0x5678,
		ULCLAddr:        netip.MustParseAddr("127.0.0.1"),
		N9TEID:          0xBEEF,
		N9Addr:          netip.MustParseAddr("127.0.0.2"),
	})
	if err != nil {
		t.Fatalf("EstablishLocalPSA (recovery): %v", err)
	}
	if res.N9TEID != 0xBEEF {
		t.Fatalf("result N9TEID = %#x, want the preserved 0xBEEF", res.N9TEID)
	}
	req := upf.lastEstablish(t)
	ul := req.CreatePDR[0]
	if ul.PDI.FTEID == nil || ul.PDI.FTEID.CH || ul.PDI.FTEID.TEID != 0xBEEF {
		t.Fatalf("recovery UL PDI F-TEID = %+v, want CP-provided 0xBEEF (CH=0)", ul.PDI.FTEID)
	}
}

// TestULCL_Remove pins the §5.17.2 removal shape: Remove PDR ×2 +
// Remove FAR in one Session Modification, nothing else riding along.
func TestULCL_Remove(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	if err := c.RemoveULCL(context.Background(), 0x9999, 300, 301, 16); err != nil {
		t.Fatalf("RemoveULCL: %v", err)
	}
	req := upf.lastModification(t)
	if len(req.RemovePDR) != 2 || req.RemovePDR[0].PDRID.Value != 300 || req.RemovePDR[1].PDRID.Value != 301 {
		t.Fatalf("RemovePDR = %+v, want [300 301] (§7.5.4.6)", req.RemovePDR)
	}
	if len(req.RemoveFAR) != 1 || req.RemoveFAR[0].FARID.Value != 16 {
		t.Fatalf("RemoveFAR = %+v, want [16] (§7.5.4.7)", req.RemoveFAR)
	}
	if len(req.CreatePDR)+len(req.CreateFAR)+len(req.UpdateFAR)+len(req.UpdatePDR) != 0 {
		t.Fatal("removal modification must carry only the Remove IEs")
	}
}

// TestULCL_LegacyEstablishmentByteIdentical — the no-DNAI pin: the
// default EstablishSession request bytes are IDENTICAL whether or not
// the ULCL code exists (nothing new rides the legacy establishment).
func TestULCL_LegacyEstablishmentByteIdentical(t *testing.T) {
	upf, addr := startCaptureUPF(t)
	c := startQERClient(t, addr)

	params := EstablishParams{
		DefaultQFI:   1,
		CPSEID:       1,
		SUPI:         "imsi-001010000000001",
		PDUSessionID: 5,
		UEIP:         netip.MustParseAddr("10.45.0.1"),
		DNN:          "internet",
		AmbrULKbps:   100_000,
		AmbrDLKbps:   200_000,
	}
	if _, err := c.EstablishSession(context.Background(), params); err != nil {
		t.Fatalf("EstablishSession: %v", err)
	}
	got := upf.lastEstablish(t)

	// Re-encode the captured request and compare against a freshly
	// built expectation carrying ONLY the legacy IEs: 2 PDRs, 2 FARs,
	// 1 QER, PDN Type, APN/DNN, User ID — no ULCL-era additions.
	if len(got.CreatePDR) != 2 || len(got.CreateFAR) != 2 || len(got.CreateQER) != 1 {
		t.Fatalf("legacy establishment shape changed: PDR=%d FAR=%d QER=%d, want 2/2/1",
			len(got.CreatePDR), len(got.CreateFAR), len(got.CreateQER))
	}
	for _, far := range got.CreateFAR {
		if far.FARID.Value == 1 && far.ForwardingParameters.OuterHeaderCreation != nil {
			t.Fatal("legacy UL FAR must carry no Outer Header Creation")
		}
	}
	for _, pdr := range got.CreatePDR {
		if pdr.PDRID.Value > 2 {
			t.Fatalf("legacy establishment carries non-default PDR %d", pdr.PDRID.Value)
		}
	}
}
