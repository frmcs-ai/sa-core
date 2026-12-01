// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package eap5g

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// ---- Vendor-Id wire bytes — TS 24.502 §9.3.2.2.x mandates 10415
//      decimal, encoded as 3 bytes BE = 00 28 AF. The earlier
//      access/n3iwf skeleton encoded 0x028AF0 — a factor of 16 off.

func TestBuild5GStart_VendorIDBytes(t *testing.T) {
	pkt := Build5GStart(0x42, nil)
	// Vendor-Id at offsets 5..7
	if !bytes.Equal(pkt[5:8], []byte{0x00, 0x28, 0xAF}) {
		t.Errorf("Vendor-Id wire bytes = %x, want 00 28 AF (= 10415 dec, TS 24.502 §9.3.2.2.x)",
			pkt[5:8])
	}
	// Vendor-Type at offsets 8..11 = 0x00 00 00 03 (decimal 3).
	if vt := binary.BigEndian.Uint32(pkt[8:12]); vt != 3 {
		t.Errorf("Vendor-Type = %d, want 3 (TS 33.402 annex C / TS 24.502 §9.3.2.2.x)", vt)
	}
}

// ---- §9.3.2.2.1 5G-Start ----

func TestBuild5GStart_RoundTrip(t *testing.T) {
	pkt := Build5GStart(7, nil)
	if pkt[0] != CodeRequest {
		t.Errorf("Code = %d, want 1 (Request, RFC 3748 §4.1)", pkt[0])
	}
	if pkt[1] != 7 {
		t.Errorf("Identifier = %d, want 7", pkt[1])
	}
	if pkt[4] != TypeExpanded {
		t.Errorf("Type = %d, want 254 (RFC 3748 §5.7)", pkt[4])
	}
	if pkt[12] != byte(MsgIDStart) {
		t.Errorf("Message-Id = %d, want %d (5G-Start-Id, §9.3.2.2.1)", pkt[12], MsgIDStart)
	}
	if got := binary.BigEndian.Uint16(pkt[2:4]); int(got) != len(pkt) {
		t.Errorf("Length field = %d, actual = %d (RFC 3748 §4.1)", got, len(pkt))
	}
}

// ---- §9.3.2.2.3 EAP-Request/5G-NAS round-trip ----

func TestBuild5GNASRequest_RoundTrip(t *testing.T) {
	nas := []byte("\x7e\x00\x41\x79\x00fake-nas-pdu") // arbitrary; not parsed here
	pkt := Build5GNASRequest(0x01, nas)
	if pkt[12] != byte(MsgIDNAS) {
		t.Errorf("Message-Id = %d, want %d", pkt[12], MsgIDNAS)
	}
	// Spare byte at 13, then NAS-PDU length (2 octets) at 14..15.
	if pkt[13] != 0 {
		t.Errorf("Spare byte != 0")
	}
	if got := binary.BigEndian.Uint16(pkt[14:16]); int(got) != len(nas) {
		t.Errorf("NAS-PDU length = %d, want %d", got, len(nas))
	}
	if !bytes.Equal(pkt[16:16+len(nas)], nas) {
		t.Errorf("NAS-PDU bytes corrupted")
	}
}

// ---- §9.3.2.2.2 5G-NAS Response (UE → N3IWF) — synthesise then parse ----

func TestParse_5GNASResponse_WithANParamsAndNAS(t *testing.T) {
	guami := []byte{0x12, 0x34, 0x56, 0x78, 0x9A}
	plmn := []byte{0x09, 0xF1, 0x07}
	an := EncodeANParameters([]ANParameter{
		{Type: ANParamGUAMI, Value: guami},
		{Type: ANParamSelectedPLMN, Value: plmn},
	})
	nas := []byte("\x7e\x00\x41\x79\x00\x10\x01")
	// Build a Response/5G-NAS packet manually so we exercise Parse.
	body := []byte{0x00} // Spare
	anLen := make([]byte, 2)
	binary.BigEndian.PutUint16(anLen, uint16(len(an)))
	body = append(body, anLen...)
	body = append(body, an...)
	nasLen := make([]byte, 2)
	binary.BigEndian.PutUint16(nasLen, uint16(len(nas)))
	body = append(body, nasLen...)
	body = append(body, nas...)
	// Optional Extended-AN-parameters omitted.

	pkt := append(fixedPrefix12(CodeResponse, 0x10), byte(MsgIDNAS))
	pkt = append(pkt, body...)
	patchLen(pkt)

	got, err := Parse(pkt)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got.Code != CodeResponse {
		t.Errorf("Code = %d, want 2 (Response)", got.Code)
	}
	if got.MessageID != MsgIDNAS {
		t.Errorf("Message-Id = %d, want %d (5G-NAS-Id)", got.MessageID, MsgIDNAS)
	}
	if !bytes.Equal(got.NASPDU, nas) {
		t.Errorf("NAS-PDU not preserved")
	}
	if len(got.ANParameters) != 2 {
		t.Fatalf("expected 2 AN-parameters, got %d", len(got.ANParameters))
	}
	if got.ANParameters[0].Type != ANParamGUAMI ||
		!bytes.Equal(got.ANParameters[0].Value, guami) {
		t.Errorf("GUAMI AN-param mismatch: %+v", got.ANParameters[0])
	}
	if got.ANParameters[1].Type != ANParamSelectedPLMN ||
		!bytes.Equal(got.ANParameters[1].Value, plmn) {
		t.Errorf("PLMN AN-param mismatch: %+v", got.ANParameters[1])
	}
}

// ---- Negative: bogus Vendor-Id is rejected ----

func TestParse_RejectsBadVendorID(t *testing.T) {
	pkt := Build5GStart(1, nil)
	// Tamper Vendor-Id to 0x028AF0 (the bogus value the legacy
	// access/n3iwf skeleton was emitting).
	pkt[5], pkt[6], pkt[7] = 0x02, 0x8A, 0xF0
	if _, err := Parse(pkt); err == nil {
		t.Errorf("Parse accepted Vendor-Id != 10415 (TS 24.502 §9.3.2.2.x)")
	}
}

func TestParse_RejectsBadType(t *testing.T) {
	pkt := Build5GStart(1, nil)
	pkt[4] = 1 // Type=Identity, not Expanded
	if _, err := Parse(pkt); err == nil {
		t.Errorf("Parse accepted Type != 254 (RFC 3748 §5.7)")
	}
}

func TestParse_RejectsLengthMismatch(t *testing.T) {
	pkt := Build5GStart(1, nil)
	// Truncate by 1 — Length field will disagree with actual.
	if _, err := Parse(pkt[:len(pkt)-1]); err == nil {
		t.Errorf("Parse accepted truncated packet (RFC 3748 §4.1 Length)")
	}
}

func TestParse_TruncatedDoesNotPanic(t *testing.T) {
	for _, sz := range []int{0, 1, 4, 11, 12} {
		_, _ = Parse(make([]byte, sz))
	}
}
