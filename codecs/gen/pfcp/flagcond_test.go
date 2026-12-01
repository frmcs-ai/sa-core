// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Byte-layout tests for IEs whose YAML declares
// kind: flag_conditional. These exercise the generator's emitted
// Encode / Decode against the literal §-clause spec layouts so a
// future schema or codegen change that drifts off-spec is caught.
package pfcp

import (
	"bytes"
	"testing"
)

// TestSDFFilterFlowDescriptionByteLayout pins TS 29.244 v19.5.0
// §8.2.5 Figure 8.2.5-1 for the FD-only case (the shape the AMF/UPF
// pair sends today). Earlier hand-coded helpers packed length at
// octets 6..7, dropping the Spare octet 6 — wireshark caught it as
// "Length of Flow Description: 9840 [Malformed Packet: PFCP]".
func TestSDFFilterFlowDescriptionByteLayout(t *testing.T) {
	fd := "permit out ip from 10.46.0.2/32 to any"
	if len(fd) != 38 {
		t.Fatalf("test fixture length = %d, expected 38", len(fd))
	}
	s := SDFFilter{FlowDescription: fd}
	got := s.Encode()
	if len(got) != 4+len(fd) {
		t.Fatalf("encoded length = %d, want %d", len(got), 4+len(fd))
	}
	if got[0] != 0x01 {
		t.Errorf("octet 5 (flags) = 0x%02X, want 0x01 (FD bit only)", got[0])
	}
	if got[1] != 0x00 {
		t.Errorf("octet 6 (spare) = 0x%02X, want 0x00", got[1])
	}
	if got[2] != 0x00 || got[3] != 0x26 {
		t.Errorf("octets 7-8 (length) = 0x%02X 0x%02X, want 0x00 0x26",
			got[2], got[3])
	}
	if string(got[4:]) != fd {
		t.Errorf("flow description bytes = %q, want %q", string(got[4:]), fd)
	}

	// Round-trip.
	var rt SDFFilter
	if err := rt.Decode(got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rt.FlowDescription != fd {
		t.Errorf("round-trip FD = %q, want %q", rt.FlowDescription, fd)
	}
}

// TestSDFFilterAllFlags exercises every conditional sub-field so a
// future YAML / generator change that drops one stays caught.
func TestSDFFilterAllFlags(t *testing.T) {
	ttc := uint16(0x1234)
	spi := uint32(0x89ABCDEF)
	fl := uint32(0x000123) // 24-bit
	id := uint32(0x42435253)
	smmii := [][]byte{[]byte("a"), []byte("bc")}
	s := SDFFilter{
		FlowDescription:        "permit ip any any",
		ToSTrafficClass:        &ttc,
		SecurityParameterIndex: &spi,
		FlowLabel:              &fl,
		SDFFilterID:            &id,
		SMMII:                  smmii,
	}
	out := s.Encode()
	if out[0] != 0x3F { // FD|TTC|SPI|FL|BID|SMMII = 0x01|0x02|0x04|0x08|0x10|0x20
		t.Errorf("flags = 0x%02X, want 0x3F", out[0])
	}
	var rt SDFFilter
	if err := rt.Decode(out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rt.FlowDescription != s.FlowDescription {
		t.Errorf("FD: %q vs %q", rt.FlowDescription, s.FlowDescription)
	}
	if rt.ToSTrafficClass == nil || *rt.ToSTrafficClass != ttc {
		t.Errorf("TTC: %+v vs %d", rt.ToSTrafficClass, ttc)
	}
	if rt.SecurityParameterIndex == nil || *rt.SecurityParameterIndex != spi {
		t.Errorf("SPI: %+v vs 0x%X", rt.SecurityParameterIndex, spi)
	}
	if rt.FlowLabel == nil || *rt.FlowLabel != fl {
		t.Errorf("FL: %+v vs 0x%X", rt.FlowLabel, fl)
	}
	if rt.SDFFilterID == nil || *rt.SDFFilterID != id {
		t.Errorf("BID: %+v vs 0x%X", rt.SDFFilterID, id)
	}
	if len(rt.SMMII) != 2 || !bytes.Equal(rt.SMMII[0], smmii[0]) || !bytes.Equal(rt.SMMII[1], smmii[1]) {
		t.Errorf("SMMII: %v vs %v", rt.SMMII, smmii)
	}
}

// TestSDFFilterEmptyFlags accepts a 2-byte spec-minimum SDF Filter
// (flags=0, spare=0). YAML's earlier min_length=3 incorrectly
// rejected it; new min_length=2 + Decode allows.
func TestSDFFilterEmptyFlags(t *testing.T) {
	var rt SDFFilter
	if err := rt.Decode([]byte{0x00, 0x00}); err != nil {
		t.Errorf("decode 2-byte all-flags-clear SDF: %v", err)
	}
	if rt.FlowDescription != "" || rt.ToSTrafficClass != nil ||
		rt.SecurityParameterIndex != nil || rt.FlowLabel != nil ||
		rt.SDFFilterID != nil || len(rt.SMMII) != 0 {
		t.Errorf("expected zero-value SDFFilter, got %+v", rt)
	}
}

// TestUserIDRoundTrip pins TS 29.244 §8.2.101 — IMSI/IMEI/MSISDN are
// digit strings (TBCD packed by the generator), the rest are UTF-8.
func TestUserIDRoundTrip(t *testing.T) {
	src := UserID{
		IMSI:   "001011234567098",
		IMEI:   "1234567890123456",
		MSISDN: "15551234",
		NAI:    "23",
		SUPI:   "001011234567098",
		GPSI:   "msisdn-15551234",
		PEI:    "imeisv-12345",
	}
	enc := src.Encode()
	if enc[0] != 0x7F { // bits 0..6 all set
		t.Errorf("flags = 0x%02X, want 0x7F", enc[0])
	}
	var rt UserID
	if err := rt.Decode(enc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rt.IMSI != src.IMSI || rt.IMEI != src.IMEI || rt.MSISDN != src.MSISDN {
		t.Errorf("digit strings mismatch: %+v vs %+v", rt, src)
	}
	if rt.NAI != src.NAI || rt.SUPI != src.SUPI ||
		rt.GPSI != src.GPSI || rt.PEI != src.PEI {
		t.Errorf("UTF-8 fields mismatch: %+v vs %+v", rt, src)
	}
}

// TestUserIDSUPIPlusNAI covers the deployment-specific shape: SUPI =
// IMSI string, NAI = decimal pduSessionID. Pins the byte layout the
// SMF↔UPF pair depends on. NAI (bit 3) must encode BEFORE SUPI (bit 4).
func TestUserIDSUPIPlusNAI(t *testing.T) {
	u := UserID{SUPI: "001011234567098", NAI: "5"}
	enc := u.Encode()
	if enc[0] != 0x18 { // SUPIF (0x10) | NAIF (0x08)
		t.Errorf("flags = 0x%02X, want 0x18 (SUPIF|NAIF)", enc[0])
	}
	if enc[1] != byte(len("5")) || string(enc[2:3]) != "5" {
		t.Errorf("NAI not first sub-field: % X", enc[1:])
	}
	if enc[3] != byte(len(u.SUPI)) || string(enc[4:4+len(u.SUPI)]) != u.SUPI {
		t.Errorf("SUPI not after NAI: % X", enc[3:])
	}
}
