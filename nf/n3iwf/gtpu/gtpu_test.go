// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gtpu

import (
	"bytes"
	"errors"
	"testing"
)

func TestEncapDecap_GPDU_RoundTrip(t *testing.T) {
	inner := []byte{0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00,
		0x40, 0x11, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01,
		0x0A, 0x00, 0x00, 0x02}
	pkt, err := EncapGPDU(0xDEADBEEF, inner)
	if err != nil {
		t.Fatalf("EncapGPDU: %v", err)
	}
	if len(pkt) != HeaderLen+len(inner) {
		t.Errorf("packet length = %d, want %d", len(pkt), HeaderLen+len(inner))
	}
	// Wire-format spot-checks per §5.1.
	if pkt[0] != flagsBaseGPDU {
		t.Errorf("flags = %08b, want %08b (V=1, PT=1, no opts)", pkt[0], flagsBaseGPDU)
	}
	if pkt[1] != byte(MsgGPDU) {
		t.Errorf("Msg Type = %d, want %d (G-PDU per TS 29.281 §6.1)", pkt[1], MsgGPDU)
	}
	if pkt[2] != 0 || pkt[3] != byte(len(inner)) {
		t.Errorf("Length field bytes = %02x%02x, want 00%02x", pkt[2], pkt[3], len(inner))
	}
	if pkt[4] != 0xDE || pkt[5] != 0xAD || pkt[6] != 0xBE || pkt[7] != 0xEF {
		t.Errorf("TEID bytes = %x, want DEADBEEF", pkt[4:8])
	}

	hdr, tpdu, err := DecodeGPDU(pkt)
	if err != nil {
		t.Fatalf("DecodeGPDU: %v", err)
	}
	if hdr.TEID != 0xDEADBEEF {
		t.Errorf("TEID = %x, want DEADBEEF", hdr.TEID)
	}
	if hdr.Type != MsgGPDU {
		t.Errorf("type = %d, want %d", hdr.Type, MsgGPDU)
	}
	if !bytes.Equal(tpdu, inner) {
		t.Errorf("T-PDU mismatch after round-trip")
	}
}

func TestEncap_RejectsEmptyTPDU(t *testing.T) {
	if _, err := EncapGPDU(1, nil); err == nil {
		t.Fatal("EncapGPDU accepted empty T-PDU")
	}
}

func TestDecode_RejectsBadVersion(t *testing.T) {
	pkt, _ := EncapGPDU(7, []byte{1, 2, 3, 4})
	pkt[0] = 0b00010000 // V=0, PT=1 — TS 29.281 §5.1 mandates V=1
	if _, _, err := DecodeHeader(pkt); err == nil {
		t.Fatal("DecodeHeader accepted V=0 (TS 29.281 §5.1 violation)")
	}
}

func TestDecode_RejectsGTPPrime(t *testing.T) {
	pkt, _ := EncapGPDU(7, []byte{1, 2, 3, 4})
	pkt[0] = 0b00100000 // V=1, PT=0 (GTP')
	if _, _, err := DecodeHeader(pkt); err == nil {
		t.Fatal("DecodeHeader accepted PT=0 (GTP' is out of scope per package doc)")
	}
}

func TestDecode_LengthMismatch_Rejected(t *testing.T) {
	pkt, _ := EncapGPDU(1, []byte{0xAA, 0xBB, 0xCC})
	// Bump the Length field but don't add bytes.
	pkt[3] = 99
	if _, _, err := DecodeHeader(pkt); err == nil {
		t.Fatal("DecodeHeader accepted Length-field mismatch (TS 29.281 §5.1)")
	}
}

func TestDecode_WithSequenceNumber(t *testing.T) {
	// Synthesise a G-PDU with S=1 to cover the §5.1 NOTE 4 path.
	tpdu := []byte{0x99, 0x88}
	totalPayload := 4 + len(tpdu) // 4 optional + tpdu
	pkt := []byte{
		flagsBaseGPDU | flagS, // V=1 PT=1 S=1
		byte(MsgGPDU),
		0, byte(totalPayload),
		0xCA, 0xFE, 0xBA, 0xBE, // TEID
		0x12, 0x34, // Sequence Number
		0x00,       // N-PDU (ignored, PN=0)
		0x00,       // Next Ext (ignored, E=0)
	}
	pkt = append(pkt, tpdu...)
	hdr, body, err := DecodeGPDU(pkt)
	if err != nil {
		t.Fatalf("DecodeGPDU: %v", err)
	}
	if !hdr.HasSeq || hdr.Seq != 0x1234 {
		t.Errorf("Sequence Number = %x (HasSeq=%v), want 1234 / true", hdr.Seq, hdr.HasSeq)
	}
	if !bytes.Equal(body, tpdu) {
		t.Errorf("T-PDU = %x, want %x", body, tpdu)
	}
}

func TestDecodeGPDU_NotGPDU_ReturnsErrNotGPDU(t *testing.T) {
	// Build a §5.1-shaped Echo Request (type=1) — should parse but
	// flag as not-a-G-PDU.
	pkt := []byte{
		flagsBaseGPDU,
		byte(MsgEchoRequest),
		0, 0,
		0, 0, 0, 0,
	}
	_, _, err := DecodeGPDU(pkt)
	if !errors.Is(err, ErrNotGPDU) {
		t.Errorf("err = %v, want ErrNotGPDU", err)
	}
}

// TestEncap_KnownVector_CrossLanguage locks the wire bytes produced
// for a fixed (TEID, inner) tuple. The same constant is asserted by
// the Python tester at tests/test_gtpu_known_vector.py — any drift
// in §5.1 framing (flags, msg type, length, TEID layout) on either
// side fails the matching test on the other.
//
// GTP-U is fully deterministic — no IV, no seq counter — so this is
// stricter than the ESP vector and catches every byte that affects
// the wire.
func TestEncap_KnownVector_CrossLanguage(t *testing.T) {
	inner := []byte{
		0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x40, 0x00,
		0x40, 0x01, 0xf7, 0xc8, 0x0a, 0x00, 0x00, 0x01,
		0x0a, 0x00, 0x00, 0x02,
	}
	got, err := EncapGPDU(0xCAFEBABE, inner)
	if err != nil {
		t.Fatalf("EncapGPDU: %v", err)
	}
	want := []byte{
		0x30, 0xff, 0x00, 0x14, // Flags=V1|PT=0x30, MsgType=255, Length=20
		0xca, 0xfe, 0xba, 0xbe, // TEID
		0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x40, 0x00,
		0x40, 0x01, 0xf7, 0xc8, 0x0a, 0x00, 0x00, 0x01,
		0x0a, 0x00, 0x00, 0x02,
	}
	if !bytes.Equal(got, want) {
		t.Errorf("GTP-U wire bytes drifted from Python reference vector:\n  got:  %x\n  want: %x", got, want)
	}
}
