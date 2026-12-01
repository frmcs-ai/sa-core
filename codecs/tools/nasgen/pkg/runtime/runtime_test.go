// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package runtime

import (
	"bytes"
	"errors"
	"testing"
)

func TestBufferBounds(t *testing.T) {
	b := NewNASBuffer([]byte{0x01, 0x02})
	if _, err := b.ReadBytes(3); !errors.Is(err, ErrBufferTooShort) {
		t.Fatalf("expected ErrBufferTooShort, got %v", err)
	}
	if b.Offset() != 0 {
		t.Fatalf("offset advanced on failed read: %d", b.Offset())
	}
}

func TestTLVRoundTrip(t *testing.T) {
	enc := NewNASEncoder()
	if err := enc.EncodeTLV(0x2E, []byte{0xAA, 0xBB, 0xCC}); err != nil {
		t.Fatal(err)
	}
	want := []byte{0x2E, 0x03, 0xAA, 0xBB, 0xCC}
	if !bytes.Equal(enc.Bytes(), want) {
		t.Fatalf("TLV encode mismatch: got %x want %x", enc.Bytes(), want)
	}

	dec := NewNASBuffer(enc.Bytes())
	iei, v, err := dec.DecodeTLV()
	if err != nil {
		t.Fatal(err)
	}
	if iei != 0x2E || !bytes.Equal(v, []byte{0xAA, 0xBB, 0xCC}) {
		t.Fatalf("decode mismatch: iei=%02X value=%x", iei, v)
	}
}

func TestTLVERoundTrip(t *testing.T) {
	value := bytes.Repeat([]byte{0x5A}, 300) // > 255 to test 2-byte length
	enc := NewNASEncoder()
	if err := enc.EncodeTLVE(0x70, value); err != nil {
		t.Fatal(err)
	}
	if enc.Len() != 3+300 {
		t.Fatalf("TLV-E wrong length: %d", enc.Len())
	}
	dec := NewNASBuffer(enc.Bytes())
	iei, v, err := dec.DecodeTLVE()
	if err != nil {
		t.Fatal(err)
	}
	if iei != 0x70 || !bytes.Equal(v, value) {
		t.Fatalf("TLV-E decode mismatch")
	}
}

func TestHalfOctetPair(t *testing.T) {
	enc := NewNASEncoder()
	// low=7 (ngKSI no-key-available), high=1 (initial registration)
	if err := enc.WriteHalfOctetByte(0x07, 0x01); err != nil {
		t.Fatal(err)
	}
	if enc.Bytes()[0] != 0x17 {
		t.Fatalf("half-octet packed wrong: %02X", enc.Bytes()[0])
	}
	dec := NewNASBuffer(enc.Bytes())
	low, high, err := dec.ReadHalfOctetByte()
	if err != nil {
		t.Fatal(err)
	}
	if low != 0x07 || high != 0x01 {
		t.Fatalf("half-octet unpack wrong: low=%X high=%X", low, high)
	}
}

func TestPlmnBCD(t *testing.T) {
	// MCC=310 MNC=410 (AT&T)
	p := PlmnId{MCC: "310", MNC: "410"}
	enc := p.EncodeBCD()
	want := []byte{0x13, 0x00, 0x14} // (MCC2|MCC1)=1|3=0x13 ; (MNC3|MCC3)=0|0=0x00 ; (MNC2|MNC1)=1|4=0x14
	if !bytes.Equal(enc, want) {
		t.Fatalf("PLMN BCD 3-digit MNC: got %x want %x", enc, want)
	}
	p2, err := DecodePlmnBCD(enc)
	if err != nil {
		t.Fatal(err)
	}
	if p2.MCC != "310" || p2.MNC != "410" {
		t.Fatalf("PLMN round-trip: got %+v", p2)
	}

	// 2-digit MNC
	p3 := PlmnId{MCC: "262", MNC: "01"}
	enc3 := p3.EncodeBCD()
	p4, _ := DecodePlmnBCD(enc3)
	if p4.MCC != "262" || p4.MNC != "01" {
		t.Fatalf("PLMN 2-digit MNC: got %+v", p4)
	}
}

func TestSkipUnknownIE(t *testing.T) {
	// Type 4 TLV with unknown IEI 0x70
	data := []byte{0x70, 0x03, 0xDE, 0xAD, 0xBE, 0x40, 0x01, 0xFF}
	b := NewNASBuffer(data)
	iei, _ := b.ReadByte()
	if err := b.SkipUnknownIE(iei); err != nil {
		t.Fatal(err)
	}
	if b.Offset() != 5 {
		t.Fatalf("skip advanced to offset %d, want 5", b.Offset())
	}
	// Next IEI 0x40 is Type 4 too
	iei2, _ := b.ReadByte()
	if err := b.SkipUnknownIE(iei2); err != nil {
		t.Fatal(err)
	}
	if !b.EOF() {
		t.Fatalf("expected EOF, offset=%d remaining=%d", b.Offset(), b.Remaining())
	}
}
