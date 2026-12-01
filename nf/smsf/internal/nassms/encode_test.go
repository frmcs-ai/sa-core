// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nassms

import "testing"

// TestGSM7PackRoundTrip verifies gsm7Encode/packSeptets is the inverse
// of unpackSeptets/gsm7Decode for a GSM-7 representable string.
func TestGSM7PackRoundTrip(t *testing.T) {
	for _, text := range []string{"hello", "Test 123!", "@$ ABC xyz", ""} {
		septets, udl := gsm7Encode(text)
		packed := packSeptets(septets)
		back := gsm7Decode(packed, udl)
		if back != text {
			t.Fatalf("gsm7 round-trip: got %q, want %q", back, text)
		}
	}
}

// TestEncodeMTDeliver_GSM7 builds the full MT stack and decodes it back
// through the CP/RP layers + SMS-DELIVER TPDU.
func TestEncodeMTDeliver_GSM7(t *testing.T) {
	const (
		ti     = 0x00
		rpRef  = 0x2A
		scAddr = "+12065550100"
		origin = "+447700900123"
		text   = "Hello from the network!"
	)
	var scts [7]byte // fixed timestamp for determinism.

	cp := EncodeMTDeliver(ti, rpRef, scAddr, origin, text, scts)

	// CP-DATA → RP-PDU.
	cpMsg, err := DecodeCP(cp)
	if err != nil {
		t.Fatalf("DecodeCP: %v", err)
	}
	if cpMsg.MsgType != CPData {
		t.Fatalf("CP msgType=0x%02X, want CP-DATA", cpMsg.MsgType)
	}

	// RP-PDU → TPDU. It is the net→MS direction.
	rp, err := DecodeRP(cpMsg.UserData)
	if err != nil {
		t.Fatalf("DecodeRP: %v", err)
	}
	if rp.MTI != RPDataNetToMS {
		t.Fatalf("RP MTI=0x%02X, want RP-DATA(net→MS)", rp.MTI)
	}
	if rp.Reference != rpRef {
		t.Fatalf("RP reference=0x%02X, want 0x%02X", rp.Reference, rpRef)
	}

	// SMS-DELIVER TPDU: TP-MTI=0, TP-OA, TP-PID, TP-DCS(0), TP-SCTS(7),
	// TP-UDL, TP-UD.
	tpdu := rp.UserData
	if tpdu[0]&0x03 != 0x00 {
		t.Fatalf("TP-MTI=%d, want 0 (SMS-DELIVER)", tpdu[0]&0x03)
	}
	oa, oaBytes := DecodeAddress(tpdu, 1)
	if oa != origin {
		t.Fatalf("TP-OA=%q, want %q", oa, origin)
	}
	off := 1 + oaBytes
	off++ // TP-PID.
	dcs := tpdu[off]
	off++
	if dcs != 0x00 {
		t.Fatalf("TP-DCS=0x%02X, want 0x00 (GSM 7-bit)", dcs)
	}
	off += 7 // TP-SCTS.
	udl := int(tpdu[off])
	off++
	got := gsm7Decode(tpdu[off:], udl)
	if got != text {
		t.Fatalf("decoded MT text=%q, want %q", got, text)
	}
}

// TestEncodeMTDeliver_UCS2 verifies non-GSM-7 text uses the UCS2 path.
func TestEncodeMTDeliver_UCS2(t *testing.T) {
	const text = "你好 🌍" // Chinese + emoji — outside GSM-7.
	var scts [7]byte
	cp := EncodeMTDeliver(0, 1, "+12065550100", "+447700900123", text, scts)
	cpMsg, err := DecodeCP(cp)
	if err != nil {
		t.Fatalf("DecodeCP: %v", err)
	}
	rp, err := DecodeRP(cpMsg.UserData)
	if err != nil {
		t.Fatalf("DecodeRP: %v", err)
	}
	tpdu := rp.UserData
	_, oaBytes := DecodeAddress(tpdu, 1)
	off := 1 + oaBytes + 1 // skip TP-OA + TP-PID.
	if tpdu[off] != 0x08 {
		t.Fatalf("TP-DCS=0x%02X, want 0x08 (UCS2)", tpdu[off])
	}
	off += 1 + 7 // TP-DCS + TP-SCTS.
	udl := int(tpdu[off])
	off++
	got, err := DecodeUserData("ucs2", udl, nil, tpdu[off:off+udl])
	if err != nil {
		t.Fatalf("DecodeUserData ucs2: %v", err)
	}
	if got != text {
		t.Fatalf("decoded UCS2 text=%q, want %q", got, text)
	}
}

// TestBuildAcks checks the CP-ACK / RP-ACK shapes.
func TestBuildAcks(t *testing.T) {
	cpAck := BuildCPAck(0x05)
	if len(cpAck) != 2 || cpAck[0] != (0x05<<4|0x09) || cpAck[1] != CPAck {
		t.Fatalf("CP-ACK = % x, want TI=5 PD=9 msgType=CP-ACK", cpAck)
	}
	if _, err := DecodeCP(cpAck); err != nil {
		t.Fatalf("CP-ACK must decode cleanly: %v", err)
	}
	rpAck := BuildRPAck(0x2A)
	if len(rpAck) != 2 || rpAck[0] != RPAckNetToMS || rpAck[1] != 0x2A {
		t.Fatalf("RP-ACK = % x, want MTI=RP-ACK(net→MS) ref=0x2A", rpAck)
	}
}
