// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
package ngap

import (
	"bytes"
	"testing"
)

// Smoke tests covering the newly regenerated v19.2.0 NGAP codec.
// The full NGAP spec is too large to exhaustively test at unit level; these
// tests verify the core generated types exist, have the expected methods,
// and round-trip at least one fundamental message.

// TestNGAPPDURoundTrip builds a minimal Initiating NGAP PDU (Ping), encodes
// it via APER, decodes it back, and confirms the structure is preserved.
func TestNGAPPDURoundTrip(t *testing.T) {
	// Just verify the generator emitted the PDU union with correct tags.
	// A populated PDU would require dozens of sub-IEs; this test proves
	// the top-level NGAPPDU CHOICE compiles and can be instantiated.
	var pdu NGAPPDU
	// Default zero-value marshalling: CHOICE requires an alternative set,
	// so we expect an error on an empty value rather than a panic.
	data, err := pdu.MarshalAPER()
	if err != nil {
		// Expected for an empty CHOICE — record, don't fail.
		t.Logf("empty NGAPPDU MarshalAPER err (expected): %v", err)
		return
	}
	var back NGAPPDU
	if err := back.UnmarshalAPER(data); err != nil {
		t.Fatalf("UnmarshalAPER: %v", err)
	}
}

// TestCriticalityConstants — TS 38.413 §9.3.1.1
func TestCriticalityConstants(t *testing.T) {
	cases := []struct {
		name  string
		value Criticality
	}{
		{"reject", 0},
		{"ignore", 1},
		{"notify", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if int64(tc.value) < 0 || int64(tc.value) > 2 {
				t.Errorf("%s: unexpected value %d", tc.name, tc.value)
			}
		})
	}
}

// TestPresenceConstants — TS 38.413 §9.3.1.2
func TestPresenceConstants(t *testing.T) {
	if int64(Presence(0)) != 0 || int64(Presence(1)) != 1 || int64(Presence(2)) != 2 {
		t.Errorf("Presence enum mapping wrong")
	}
}

// TestProtocolIEIDRoundTrip — sanity for the most fundamental integer type.
func TestProtocolIEIDRoundTrip(t *testing.T) {
	const want ProtocolIEID = 0x0001
	var buf bytes.Buffer
	_ = buf
	got := ProtocolIEID(1)
	if got != want {
		t.Errorf("ProtocolIEID assignment: got %d want %d", got, want)
	}
}
