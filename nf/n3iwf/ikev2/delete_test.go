// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ikev2

import (
	"bytes"
	"testing"
)

func TestDelete_RoundTrip_IKE(t *testing.T) {
	in := &Delete{ProtocolID: ProtocolIKE, SPISize: 0}
	wire := in.Marshal()
	if len(wire) != 4 {
		t.Errorf("len(wire) = %d, want 4 (IKE Delete carries no SPIs)", len(wire))
	}
	out, err := ParseDelete(wire)
	if err != nil {
		t.Fatalf("ParseDelete: %v", err)
	}
	if out.ProtocolID != ProtocolIKE || out.SPISize != 0 || len(out.SPIs) != 0 {
		t.Errorf("got %+v, want IKE Delete with no SPIs", out)
	}
}

func TestDelete_RoundTrip_ESP_TwoSPIs(t *testing.T) {
	in := &Delete{
		ProtocolID: ProtocolESP,
		SPISize:    4,
		SPIs:       [][]byte{{0xDE, 0xAD, 0xBE, 0xEF}, {0xCA, 0xFE, 0xBA, 0xBE}},
	}
	wire := in.Marshal()
	out, err := ParseDelete(wire)
	if err != nil {
		t.Fatalf("ParseDelete: %v", err)
	}
	if out.ProtocolID != ProtocolESP || out.SPISize != 4 {
		t.Errorf("got %+v", out)
	}
	if len(out.SPIs) != 2 {
		t.Fatalf("got %d SPIs, want 2", len(out.SPIs))
	}
	if !bytes.Equal(out.SPIs[0], in.SPIs[0]) || !bytes.Equal(out.SPIs[1], in.SPIs[1]) {
		t.Errorf("SPI round-trip mismatch")
	}
}

func TestParseDelete_IKEWithSPI_Rejected(t *testing.T) {
	// §3.11: IKE Delete MUST have SPI Size 0. Reject 4.
	buf := []byte{byte(ProtocolIKE), 4, 0, 1, 0, 0, 0, 1}
	if _, err := ParseDelete(buf); err == nil {
		t.Error("ParseDelete accepted IKE with SPI Size 4 (RFC 7296 §3.11 violation)")
	}
}

func TestParseDelete_ESPWith3ByteSPI_Rejected(t *testing.T) {
	// §3.11: AH/ESP SPI Size MUST be 4.
	buf := []byte{byte(ProtocolESP), 3, 0, 1, 1, 2, 3}
	if _, err := ParseDelete(buf); err == nil {
		t.Error("ParseDelete accepted ESP with SPI Size 3")
	}
}

func TestParseDelete_TruncatedSPIArray(t *testing.T) {
	// Claims 2 SPIs but only one's worth of bytes follow.
	buf := []byte{byte(ProtocolESP), 4, 0, 2, 0xDE, 0xAD, 0xBE, 0xEF}
	if _, err := ParseDelete(buf); err == nil {
		t.Error("ParseDelete accepted truncated SPI array")
	}
}
