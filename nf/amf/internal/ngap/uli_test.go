// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// uli_test.go — wire pins for the User Location Information decode
// (TS 38.413 §9.3.1.16 userLocationInformationNR) and the N3IWF
// branch of the NG Setup GlobalRANNodeID parse (§9.3.1.5).
package ngap

import (
	"bytes"
	"testing"

	asnruntime "github.com/makemytechnology/asn1go/pkg/runtime"
	genngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
)

// testULINR builds a UserLocationInformation carrying the NR choice
// with NR-CGI {PLMN 00f110, NCI 0x0012d6870} + TAI {00f110, TAC
// 000001}.
func testULINR(t *testing.T) *genngap.UserLocationInformation {
	t.Helper()
	nci, err := NRCellIdentityBits("0012d6870")
	if err != nil {
		t.Fatalf("NRCellIdentityBits: %v", err)
	}
	plmn := []byte{0x00, 0xF1, 0x10}
	return &genngap.UserLocationInformation{
		Present: genngap.UserLocationInformationPresentUserLocationInformationNR,
		UserLocationInformationNR: &genngap.UserLocationInformationNR{
			NRCGI: genngap.NRCGI{
				PLMNIdentity:   genngap.PLMNIdentity(plmn),
				NRCellIdentity: nci,
			},
			TAI: genngap.TAI{
				PLMNIdentity: genngap.PLMNIdentity(plmn),
				TAC:          genngap.TAC([]byte{0x00, 0x00, 0x01}),
			},
		},
	}
}

// TestParseULINR_WirePin — an InitialUEMessage carrying the ULI IE
// (id 121) APER-round-trips and parseULINR flattens NR-CGI + TAI into
// the persisted tuple, including the 36-bit → 9-hex-char NCI render.
func TestParseULINR_WirePin(t *testing.T) {
	ranID := genngap.RANUENGAPID(77)
	nas := genngap.NASPDU([]byte{0x7E, 0x00, 0x41})
	msg := genngap.InitialUEMessage{
		ProtocolIEs: []genngap.InitialUEMessageIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdRANUENGAPID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.InitialUEMessageIEsValue{
					Present:     genngap.InitialUEMessageIEsValuePresentRANUENGAPID,
					RANUENGAPID: &ranID,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdNASPDU),
				Criticality: genngap.CriticalityReject,
				Value: genngap.InitialUEMessageIEsValue{
					Present: genngap.InitialUEMessageIEsValuePresentNASPDU,
					NASPDU:  &nas,
				},
			},
			{
				Id:          genngap.ProtocolIEID(genngap.IdUserLocationInformation),
				Criticality: genngap.CriticalityReject,
				Value: genngap.InitialUEMessageIEsValue{
					Present:                 genngap.InitialUEMessageIEsValuePresentUserLocationInformation,
					UserLocationInformation: testULINR(t),
				},
			},
		},
	}
	wire, err := msg.MarshalAPER()
	if err != nil {
		t.Fatalf("marshal InitialUEMessage: %v", err)
	}
	var back genngap.InitialUEMessage
	if err := back.UnmarshalAPER(wire); err != nil {
		t.Fatalf("unmarshal InitialUEMessage: %v", err)
	}
	var got *genngap.UserLocationInformation
	for i := range back.ProtocolIEs {
		if int64(back.ProtocolIEs[i].Id) == int64(genngap.IdUserLocationInformation) {
			got = back.ProtocolIEs[i].Value.UserLocationInformation
		}
	}
	if got == nil {
		t.Fatal("ULI IE lost on the wire round-trip")
	}
	p, ok := parseULINR(got)
	if !ok {
		t.Fatal("parseULINR refused a valid NR ULI")
	}
	if p.NRCellIDHex != "0012d6870" {
		t.Fatalf("NCI = %q, want 0012d6870", p.NRCellIDHex)
	}
	if !bytes.Equal(p.NRCGIPLMN, []byte{0x00, 0xF1, 0x10}) ||
		!bytes.Equal(p.TAIPLMN, []byte{0x00, 0xF1, 0x10}) {
		t.Fatalf("PLMNs = % x / % x", p.NRCGIPLMN, p.TAIPLMN)
	}
	if !bytes.Equal(p.TAC, []byte{0x00, 0x00, 0x01}) {
		t.Fatalf("TAC = % x", p.TAC)
	}
}

// TestParseULINR_NonNRChoicesIgnored — the N3IWF choice (UE local IP,
// no cell identity) and a nil IE both answer ok=false, so nothing is
// persisted for them.
func TestParseULINR_NonNRChoicesIgnored(t *testing.T) {
	if _, ok := parseULINR(nil); ok {
		t.Fatal("nil ULI parsed")
	}
	n3 := &genngap.UserLocationInformation{
		Present: genngap.UserLocationInformationPresentUserLocationInformationN3IWFWithPortNumber,
	}
	if _, ok := parseULINR(n3); ok {
		t.Fatal("N3IWF ULI choice must not map to an NR cell")
	}
}

// TestParseNGSetupRequest_GlobalN3IWFID — the AMF accepts an NG Setup
// whose GlobalRANNodeID carries the globalN3IWF-ID choice (TS 38.413
// §9.3.1.5 / §9.3.1.57) — the shape nf/n3iwf/n2 encodes — and marks
// the resulting context non-3GPP.
func TestParseNGSetupRequest_GlobalN3IWFID(t *testing.T) {
	n3iwfID := genngap.N3IWFID{
		Present: genngap.N3IWFIDPresentN3IWFID,
		N3IWFID: &asnruntime.BitString{Bytes: []byte{0x00, 0x2A}, BitLength: 16},
	}
	ranNode := genngap.GlobalRANNodeID{
		Present: genngap.GlobalRANNodeIDPresentGlobalN3IWFID,
		GlobalN3IWFID: &genngap.GlobalN3IWFID{
			PLMNIdentity: genngap.PLMNIdentity([]byte{0x00, 0xF1, 0x10}),
			N3IWFID:      n3iwfID,
		},
	}
	req := &genngap.NGSetupRequest{
		ProtocolIEs: []genngap.NGSetupRequestIEsEntry{
			{
				Id:          genngap.ProtocolIEID(genngap.IdGlobalRANNodeID),
				Criticality: genngap.CriticalityReject,
				Value: genngap.NGSetupRequestIEsValue{
					Present:         genngap.NGSetupRequestIEsValuePresentGlobalRANNodeID,
					GlobalRANNodeID: &ranNode,
				},
			},
		},
	}
	g, err := parseNGSetupRequest(req)
	if err != nil {
		t.Fatalf("parseNGSetupRequest: %v", err)
	}
	if !g.NonThreeGPP {
		t.Fatal("NonThreeGPP not set for a globalN3IWF-ID peer")
	}
	if g.GlobalGnbIDHex != "002a" {
		t.Fatalf("GlobalGnbIDHex = %q, want 002a", g.GlobalGnbIDHex)
	}
	if !bytes.Equal(g.PLMN, []byte{0x00, 0xF1, 0x10}) {
		t.Fatalf("PLMN = % x", g.PLMN)
	}
}

// TestPage_SkipsN3IWFAssociations — a Paging never targets a
// non-3GPP association even when its (administrative) TAC matches.
func TestPage_SkipsN3IWFAssociations(t *testing.T) {
	s := newTestServer()
	s.identity = AMFIdentity{ServedGUAMIs: []ServedGUAMI{{
		PLMN: []byte{0x00, 0xF1, 0x10}, AMFRegionID: 1, AMFSetID: 1, AMFPointer: 0,
	}}}
	tac := []byte{0x00, 0x00, 0x01}
	gnbConn := &capConn{}
	n3Conn := &capConn2{}
	s.rememberGnbConn(gnbConn, 0, &GnbContext{
		GlobalGnbIDHex: "aabbcc",
		SupportedTAs:   []SupportedTAItem{{TAC: tac}},
	})
	s.rememberGnbConn(n3Conn, 0, &GnbContext{
		GlobalGnbIDHex: "002a",
		NonThreeGPP:    true,
		SupportedTAs:   []SupportedTAItem{{TAC: tac}},
	})
	n, err := s.Page(PageParams{
		FiveGTMSI: []byte{1, 2, 3, 4},
		PLMN:      []byte{0x00, 0xF1, 0x10},
		TAC:       tac,
	})
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	if n != 1 {
		t.Fatalf("paged %d gNBs, want 1 (N3IWF excluded)", n)
	}
	if len(n3Conn.sent) != 0 {
		t.Fatal("Paging sent to the N3IWF association")
	}
	if len(gnbConn.sent) != 1 {
		t.Fatal("Paging not sent to the gNB association")
	}
}

// capConn2 is a second capConn with a distinct RemoteAddr so both fit
// in the per-peer maps.
type capConn2 struct{ capConn }

func (c *capConn2) RemoteAddr() string { return "test-n3iwf:0" }
