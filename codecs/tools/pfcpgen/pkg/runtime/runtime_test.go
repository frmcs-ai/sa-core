// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package runtime

import (
	"bytes"
	"net"
	"testing"
)

func TestBufferBounds(t *testing.T) {
	b := NewBuffer([]byte{0x01, 0x02})
	if _, err := b.ReadBytes(3); err == nil {
		t.Fatal("expected error on over-read")
	}
	if b.Offset() != 0 {
		t.Fatalf("offset moved despite failed read: %d", b.Offset())
	}
}

func TestStandardIERoundTrip(t *testing.T) {
	enc := NewEncoder()
	if err := enc.EncodeIE(57 /* F-SEID */, []byte{0xAA, 0xBB, 0xCC}); err != nil {
		t.Fatal(err)
	}
	want := []byte{0x00, 0x39, 0x00, 0x03, 0xAA, 0xBB, 0xCC}
	if !bytes.Equal(enc.Bytes(), want) {
		t.Fatalf("encode: got %x want %x", enc.Bytes(), want)
	}
	b := NewBuffer(enc.Bytes())
	ie, err := b.DecodeIE()
	if err != nil {
		t.Fatal(err)
	}
	if ie.Type != 57 || ie.EnterpriseID != 0 || !bytes.Equal(ie.Value, []byte{0xAA, 0xBB, 0xCC}) {
		t.Fatalf("decode: %+v", ie)
	}
}

func TestEnterpriseIERoundTrip(t *testing.T) {
	enc := NewEncoder()
	const EID = 0x000000A1 // random enterprise number (Nokia ≈ 94 etc.; value arbitrary for test)
	if err := enc.EncodeEnterpriseIE(0x100, EID, []byte{0xDE, 0xAD}); err != nil {
		t.Fatal(err)
	}
	// TS 29.244 §8.1.1: type retains MSB, PEN is TWO octets.
	if !bytes.Equal(enc.Bytes(), []byte{0x81, 0, 0, 4, 0, 0xa1, 0xde, 0xad}) {
		t.Fatalf("wire: %x", enc.Bytes())
	}
	b := NewBuffer(enc.Bytes())
	ie, err := b.DecodeIE()
	if err != nil {
		t.Fatal(err)
	}
	if ie.Type != 0x8100 {
		t.Errorf("type: got %d want %d", ie.Type, 0x8100)
	}
	if ie.EnterpriseID != EID {
		t.Errorf("enterprise id: got %X want %X", ie.EnterpriseID, EID)
	}
	if !bytes.Equal(ie.Value, []byte{0xDE, 0xAD}) {
		t.Errorf("value: got %x", ie.Value)
	}
}

func TestGroupedIteration(t *testing.T) {
	enc := NewEncoder()
	_ = enc.EncodeIE(56, []byte{0x00, 0x01})             // PDR ID
	_ = enc.EncodeIE(29, []byte{0x00, 0x00, 0x00, 0x01}) // Precedence
	b := NewBuffer(enc.Bytes())
	var types []uint16
	if err := b.ForEachIE(func(ie *DecodedIE) error {
		types = append(types, ie.Type)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(types) != 2 || types[0] != 56 || types[1] != 29 {
		t.Fatalf("types: %v", types)
	}
}

func TestHeaderRoundTrip(t *testing.T) {
	h := &Header{
		Version:        1,
		HasSEID:        true,
		MessageType:    50, // Session Establishment Request
		Length:         12, // header bytes after octet four; no payload.
		SEID:           0xDEADBEEFCAFEBABE,
		SequenceNumber: 0x123456,
	}
	wire := h.Encode()
	got, off, err := ParseHeader(wire)
	if err != nil {
		t.Fatal(err)
	}
	if off != 16 {
		t.Errorf("SEID header size: got %d want 16", off)
	}
	if got.SEID != h.SEID || got.SequenceNumber != h.SequenceNumber || got.MessageType != h.MessageType {
		t.Errorf("round-trip mismatch: %+v vs %+v", got, h)
	}

	// Without SEID (node-related)
	h2 := &Header{Version: 1, Length: 4, HasSEID: false, MessageType: 1, SequenceNumber: 42}
	wire2 := h2.Encode()
	got2, off2, err := ParseHeader(wire2)
	if err != nil {
		t.Fatal(err)
	}
	if off2 != 8 {
		t.Errorf("no-SEID header size: got %d want 8", off2)
	}
	if got2.SequenceNumber != 42 || got2.MessageType != 1 || got2.HasSEID {
		t.Errorf("no-SEID mismatch: %+v", got2)
	}
}

func TestFSEIDRoundTrip(t *testing.T) {
	f := &FSEID{SEID: 0x11223344AABBCCDD, IPv4: net.ParseIP("10.0.0.5")}
	enc := f.Encode()
	var f2 FSEID
	if err := f2.Decode(enc); err != nil {
		t.Fatal(err)
	}
	if f2.SEID != f.SEID {
		t.Errorf("SEID: got %X want %X", f2.SEID, f.SEID)
	}
	if !f.IPv4.Equal(f2.IPv4) {
		t.Errorf("IPv4: got %v want %v", f2.IPv4, f.IPv4)
	}
}

func TestNodeIDFQDN(t *testing.T) {
	n := &NodeID{Type: 2, FQDN: "upf.example.com"}
	enc := n.Encode()
	var n2 NodeID
	if err := n2.Decode(enc); err != nil {
		t.Fatal(err)
	}
	if n2.FQDN != n.FQDN {
		t.Errorf("FQDN: got %q want %q", n2.FQDN, n.FQDN)
	}
}

func TestFTEIDWithIPv4(t *testing.T) {
	f := &FTEID{TEID: 0x12345678, IPv4: net.ParseIP("192.168.1.1")}
	enc := f.Encode()
	var f2 FTEID
	if err := f2.Decode(enc); err != nil {
		t.Fatal(err)
	}
	if f2.TEID != f.TEID || !f.IPv4.Equal(f2.IPv4) {
		t.Errorf("round-trip: %+v", f2)
	}
}

// SDFFilter and UserID byte-layout tests live in
// generated/flagcond_test.go — those types are emitted by the
// generator (kind: flag_conditional) into package pfcp, not the
// runtime. The runtime layer hosts only TBCD primitive tests +
// FTEID/FSEID/NodeID hand-rolled types.

// TestEncodeTBCDRoundTrip pins TS 29.274 v19.6.0 §8.3 — even-digit
// strings round-trip cleanly, odd-digit strings get 0xF filler in
// the high nibble of the last octet.
func TestEncodeTBCDRoundTrip(t *testing.T) {
	cases := []struct {
		digits   string
		wantHex  []byte
		wantBack string
	}{
		{"", nil, ""},
		{"12", []byte{0x21}, "12"},
		{"123", []byte{0x21, 0xF3}, "123"},
		// 15-digit IMSI "001011234567098" packed as (low, high) per
		// §8.3 figure 8.3-1: 0|0, 1|0, 1|1, 2|3, 4|5, 6|7, 0|9, 8|F.
		{"001011234567098", []byte{0x00, 0x01, 0x11, 0x32, 0x54, 0x76, 0x90, 0xF8}, "001011234567098"},
	}
	for _, c := range cases {
		got, err := EncodeTBCD(c.digits)
		if err != nil {
			t.Errorf("EncodeTBCD(%q): %v", c.digits, err)
			continue
		}
		if !bytes.Equal(got, c.wantHex) {
			t.Errorf("EncodeTBCD(%q) = % X, want % X", c.digits, got, c.wantHex)
		}
		if back := DecodeTBCD(got); back != c.wantBack {
			t.Errorf("DecodeTBCD(% X) = %q, want %q", got, back, c.wantBack)
		}
	}
}

// TestEncodeTBCDNonDigit catches non-digit input early.
func TestEncodeTBCDNonDigit(t *testing.T) {
	if _, err := EncodeTBCD("12a4"); err == nil {
		t.Error("EncodeTBCD: expected error on non-digit, got nil")
	}
}
