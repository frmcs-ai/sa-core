// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ikev2

import (
	"bytes"
	"testing"
)

func TestCP_RoundTrip_Reply_WithIP4(t *testing.T) {
	in := &CP{
		Type: CFGReply,
		Attributes: []CPAttribute{
			{Type: CPInternalIP4Address, Value: []byte{10, 0, 0, 7}},
			{Type: CPInternalIP4Netmask, Value: []byte{255, 255, 255, 0}},
			{Type: CPInternalIP4DNS, Value: []byte{8, 8, 8, 8}},
		},
	}
	wire := in.Marshal()
	// CFG Type (1) + RESERVED (3) + 3 attrs * (header 4 + 4 bytes value) = 28
	if len(wire) != 4+3*8 {
		t.Errorf("len(wire) = %d, want %d", len(wire), 4+3*8)
	}
	if wire[0] != byte(CFGReply) {
		t.Errorf("CFG Type = %d, want %d (CFG_REPLY)", wire[0], CFGReply)
	}
	// RESERVED bytes must all be zero per §3.15.
	if wire[1] != 0 || wire[2] != 0 || wire[3] != 0 {
		t.Errorf("RESERVED = %x, want 000000 (RFC 7296 §3.15)", wire[1:4])
	}

	out, err := ParseCP(wire)
	if err != nil {
		t.Fatalf("ParseCP: %v", err)
	}
	if out.Type != CFGReply {
		t.Errorf("type = %d, want %d", out.Type, CFGReply)
	}
	ip := out.FindAttr(CPInternalIP4Address)
	if ip == nil {
		t.Fatal("missing INTERNAL_IP4_ADDRESS attribute")
	}
	if !bytes.Equal(ip.Value, []byte{10, 0, 0, 7}) {
		t.Errorf("IP4 value = %x, want 0a000007", ip.Value)
	}
}

func TestParseCP_TruncatedAttr_Rejected(t *testing.T) {
	// CFG header OK, attribute header claims 100-byte value but body
	// only has 3 bytes — must reject per §3.15.1.
	buf := []byte{
		byte(CFGRequest), 0, 0, 0, // CFG header
		0x00, 0x01, // type = INTERNAL_IP4_ADDRESS
		0x00, 0x64, // length = 100
		0xAA, 0xBB, 0xCC, // only 3 octets follow
	}
	if _, err := ParseCP(buf); err == nil {
		t.Fatal("ParseCP accepted a truncated attribute")
	}
}

func TestParseCP_HighBitInTypeIgnored(t *testing.T) {
	// §3.15.1: "Reserved (1 bit) - This bit MUST be set to zero and
	// MUST be ignored on receipt." Build a CP with the R bit set on
	// the type field; we should still decode the low 15 bits.
	buf := []byte{
		byte(CFGRequest), 0, 0, 0,
		0x80, 0x01, // R bit set + type 1 (INTERNAL_IP4_ADDRESS)
		0x00, 0x00, // empty request
	}
	cp, err := ParseCP(buf)
	if err != nil {
		t.Fatalf("ParseCP: %v", err)
	}
	if a := cp.FindAttr(CPInternalIP4Address); a == nil {
		t.Errorf("type masked incorrectly — INTERNAL_IP4_ADDRESS not recognised")
	}
}

func TestCPMarshal_DoesNotSetReservedBit(t *testing.T) {
	in := &CP{
		Type:       CFGReply,
		Attributes: []CPAttribute{{Type: CPInternalIP4Address, Value: []byte{1, 2, 3, 4}}},
	}
	wire := in.Marshal()
	// Attribute starts at offset 4; high bit of byte 4 is the R bit.
	if wire[4]&0x80 != 0 {
		t.Errorf("R bit set on outbound — RFC 7296 §3.15.1: 'MUST be set to zero'")
	}
}
